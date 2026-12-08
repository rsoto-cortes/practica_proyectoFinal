import math
import os
import re
import secrets
import sqlite3
from contextlib import closing
from functools import wraps
from pathlib import Path

from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash


app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
Path(app.instance_path).mkdir(parents=True, exist_ok=True)
DATABASE_PATH = Path(app.instance_path) / "nexo.sqlite3"


def get_db_connection():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    with closing(get_db_connection()) as connection:
        with connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS usuarios (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    usuario TEXT NOT NULL COLLATE NOCASE UNIQUE,
                    correo TEXT NOT NULL COLLATE NOCASE UNIQUE,
                    password_hash TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS productos (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    nombre TEXT NOT NULL,
                    descripcion TEXT NOT NULL DEFAULT '',
                    precio REAL NOT NULL CHECK (precio >= 0),
                    stock INTEGER NOT NULL CHECK (stock >= 0)
                )
                """
            )


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if "user_id" not in session:
            flash("Inicia sesión para acceder al inventario.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped_view


@app.context_processor
def provide_csrf_token():
    def csrf_token():
        token = session.get("_csrf_token")
        if token is None:
            token = secrets.token_urlsafe(32)
            session["_csrf_token"] = token
        return token

    return {"csrf_token": csrf_token}


@app.before_request
def protect_post_requests():
    if request.method == "POST":
        expected_token = session.get("_csrf_token")
        submitted_token = request.form.get("_csrf_token", "")
        if (
            expected_token is None
            or not submitted_token
            or not secrets.compare_digest(expected_token, submitted_token)
        ):
            abort(400)


def validate_product_form():
    nombre = request.form.get("nombre", "").strip()
    descripcion = request.form.get("descripcion", "").strip()
    precio_text = request.form.get("precio", "").strip()
    stock_text = request.form.get("stock", "").strip()
    errors = []

    if not nombre:
        errors.append("El nombre del producto es obligatorio.")
    elif len(nombre) > 120:
        errors.append("El nombre no puede superar los 120 caracteres.")

    try:
        precio = float(precio_text)
        if not math.isfinite(precio) or precio < 0:
            errors.append("El precio debe ser igual o mayor que cero.")
    except ValueError:
        precio = None
        errors.append("Ingresa un precio válido.")

    try:
        stock = int(stock_text)
        if stock < 0:
            errors.append("Las existencias no pueden ser negativas.")
    except ValueError:
        stock = None
        errors.append("Ingresa un número entero válido para las existencias.")

    if errors:
        return None, errors

    return {
        "nombre": nombre,
        "descripcion": descripcion,
        "precio": precio,
        "stock": stock,
    }, []


def render_product_form(producto=None):
    datos = request.form if request.method == "POST" else {}
    return render_template("productos_form.html", producto=producto, datos=datos)


@app.get("/")
def inicio():
    if "user_id" in session:
        return redirect(url_for("productos"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("productos"))

    if request.method == "POST":
        identificador = request.form.get("usuario", "").strip()
        contrasena = request.form.get("contrasena", "")

        with closing(get_db_connection()) as connection:
            usuario = connection.execute(
                """
                SELECT id, usuario, password_hash
                FROM usuarios
                WHERE usuario = ? COLLATE NOCASE OR correo = ? COLLATE NOCASE
                """,
                (identificador, identificador),
            ).fetchone()

        if usuario is None or not check_password_hash(
            usuario["password_hash"], contrasena
        ):
            flash("Usuario o contraseña incorrectos.", "error")
            return render_template("login.html"), 401

        session.clear()
        session["user_id"] = usuario["id"]
        session["username"] = usuario["usuario"]
        flash("Sesión iniciada correctamente.", "success")
        return redirect(url_for("productos"))

    return render_template("login.html")


@app.route("/registro", methods=["GET", "POST"])
def registro():
    if "user_id" in session:
        return redirect(url_for("productos"))

    if request.method == "POST":
        usuario = request.form.get("usuario", "").strip()
        correo = request.form.get("correo", "").strip().lower()
        contrasena = request.form.get("contrasena", "")
        confirmar = request.form.get("confirmar_contrasena", "")
        errors = []

        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,30}", usuario):
            errors.append(
                "El usuario debe tener entre 3 y 30 caracteres: letras, números, punto, guion o guion bajo."
            )
        if len(correo) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", correo):
            errors.append("Ingresa un correo electrónico válido.")
        if len(contrasena) < 8:
            errors.append("La contraseña debe tener al menos 8 caracteres.")
        elif len(contrasena) > 128:
            errors.append("La contraseña no puede superar los 128 caracteres.")
        if contrasena != confirmar:
            errors.append("Las contraseñas no coinciden.")

        if errors:
            for error in errors:
                flash(error, "error")
            return render_template("registro.html"), 400

        try:
            with closing(get_db_connection()) as connection:
                with connection:
                    connection.execute(
                        """
                        INSERT INTO usuarios (usuario, correo, password_hash)
                        VALUES (?, ?, ?)
                        """,
                        (usuario, correo, generate_password_hash(contrasena)),
                    )
        except sqlite3.IntegrityError:
            flash("Ese usuario o correo ya está registrado.", "error")
            return render_template("registro.html"), 409

        flash("Cuenta creada. Ahora inicia sesión con tus datos.", "success")
        return redirect(url_for("login"))

    return render_template("registro.html")


@app.post("/logout")
@login_required
def logout():
    session.clear()
    flash("Sesión cerrada.", "success")
    return redirect(url_for("login"))


@app.get("/productos")
@login_required
def productos():
    with closing(get_db_connection()) as connection:
        lista_productos = connection.execute(
            """
            SELECT id, nombre, descripcion, precio, stock
            FROM productos
            ORDER BY nombre COLLATE NOCASE
            """
        ).fetchall()
    return render_template("productos.html", productos=lista_productos)


@app.route("/productos/nuevo", methods=["GET", "POST"])
@login_required
def producto_nuevo():
    if request.method == "POST":
        producto, errors = validate_product_form()
        if errors:
            for error in errors:
                flash(error, "error")
            return render_product_form(), 400

        with closing(get_db_connection()) as connection:
            with connection:
                connection.execute(
                    """
                    INSERT INTO productos (nombre, descripcion, precio, stock)
                    VALUES (:nombre, :descripcion, :precio, :stock)
                    """,
                    producto,
                )
        flash("El producto se agregó correctamente.", "success")
        return redirect(url_for("productos"))

    return render_product_form()


@app.route("/productos/editar/<int:producto_id>", methods=["GET", "POST"])
@login_required
def producto_editar(producto_id):
    with closing(get_db_connection()) as connection:
        producto_existente = connection.execute(
            """
            SELECT id, nombre, descripcion, precio, stock
            FROM productos
            WHERE id = ?
            """,
            (producto_id,),
        ).fetchone()

    if producto_existente is None:
        abort(404)

    if request.method == "POST":
        producto, errors = validate_product_form()
        if errors:
            for error in errors:
                flash(error, "error")
            return render_product_form(producto_existente), 400

        with closing(get_db_connection()) as connection:
            with connection:
                connection.execute(
                    """
                    UPDATE productos
                    SET nombre = :nombre,
                        descripcion = :descripcion,
                        precio = :precio,
                        stock = :stock
                    WHERE id = :id
                    """,
                    {**producto, "id": producto_id},
                )
        flash("Los cambios se guardaron correctamente.", "success")
        return redirect(url_for("productos"))

    return render_product_form(producto_existente)


with app.app_context():
    init_db()


if __name__ == "__main__":
    app.run(port=5050)