import os
import secrets
from decimal import Decimal, InvalidOperation

import psycopg
from flask import (
    Flask,
    abort,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from conexion.conexionbd import ConexionBD

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)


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
    producto = {
        "clave": request.form.get("clave", "").strip(),
        "descripcion": request.form.get("descripcion", "").strip(),
        "unidad": request.form.get("unidad", "").strip(),
        "precio": request.form.get("precio", "").strip(),
        "existencia": request.form.get("existencia", "").strip(),
    }
    errores = []

    if not producto["clave"]:
        errores.append("La clave del producto es obligatoria.")
    elif len(producto["clave"]) > 6:
        errores.append("La clave no puede superar los 6 caracteres.")

    if not producto["descripcion"]:
        errores.append("La descripción es obligatoria.")
    elif len(producto["descripcion"]) > 30:
        errores.append("La descripción no puede superar los 30 caracteres.")

    if not producto["unidad"]:
        errores.append("La unidad es obligatoria.")
    elif len(producto["unidad"]) > 30:
        errores.append("La unidad no puede superar los 30 caracteres.")

    try:
        precio = Decimal(producto["precio"])
        if not precio.is_finite() or precio < 0:
            errores.append("El precio debe ser un número igual o mayor que cero.")
        else:
            producto["precio"] = precio
    except (InvalidOperation, ValueError):
        errores.append("Ingresa un precio válido.")

    if not producto["existencia"]:
        errores.append("La existencia es obligatoria.")
    elif len(producto["existencia"]) > 25:
        errores.append("La existencia no puede superar los 25 caracteres.")

    return producto, errores


def render_database_error(message):
    return (
        render_template("errorbd.html", titulo="Error de base de datos", mensaje=message),
        503,
    )


@app.route("/")
def index():
    return render_template("base.html")


@app.route("/home")
def home():
    return render_template("home.html")


@app.route("/login")
def login():
    return render_template("login.html")


@app.route("/productos")
def productos():
    clave = request.args.get("clave", "").strip()
    if len(clave) > 6:
        return (
            render_template(
                "productos.html",
                productos=[],
                busqueda=clave,
                error="La clave no puede superar los 6 caracteres.",
            ),
            400,
        )

    try:
        conexion = ConexionBD()
        if clave:
            producto = conexion.buscar_producto(clave)
            lista_productos = [producto] if producto else []
        else:
            lista_productos = conexion.consultar_productos()
    except (psycopg.Error, KeyError):
        app.logger.exception("No fue posible consultar el inventario.")
        return render_database_error(
            "No se pudo consultar el inventario. Verifica la conexión y vuelve a intentarlo."
        )

    return render_template(
        "productos.html",
        productos=lista_productos,
        busqueda=clave,
        no_encontrado=bool(clave and not lista_productos),
    )


@app.route("/productos/nuevo", methods=["GET", "POST"])
def producto_nuevo():
    if request.method == "POST":
        producto, errores = validate_product_form()
        if errores:
            return (
                render_template(
                    "productos_form.html",
                    producto=None,
                    datos=request.form,
                    errores=errores,
                ),
                400,
            )

        try:
            ConexionBD().insertar_producto(
                producto["clave"],
                producto["descripcion"],
                producto["unidad"],
                producto["precio"],
                producto["existencia"],
            )
        except (psycopg.Error, KeyError):
            app.logger.exception("No fue posible insertar el producto.")
            return render_database_error(
                "No se pudo guardar el producto. Verifica la conexión y vuelve a intentarlo."
            )

        return redirect(url_for("productos"))

    return render_template("productos_form.html", producto=None, datos={})


@app.route("/productos/editar/<string:producto_id>", methods=["GET", "POST"])
def producto_editar(producto_id):
    try:
        producto_existente = ConexionBD().buscar_producto(producto_id)
    except (psycopg.Error, KeyError):
        app.logger.exception("No fue posible buscar el producto para editar.")
        return render_database_error(
            "No se pudo buscar el producto. Verifica la conexión y vuelve a intentarlo."
        )

    if producto_existente is None:
        abort(404)

    if request.method == "POST":
        producto, errores = validate_product_form()
        if producto["clave"] != producto_id:
            errores.append("No se puede cambiar la clave del producto.")

        if errores:
            return (
                render_template(
                    "productos_form.html",
                    producto=producto_existente,
                    datos=request.form,
                    errores=errores,
                ),
                400,
            )

        try:
            ConexionBD().modificar_producto(
                producto_id,
                producto["descripcion"],
                producto["unidad"],
                producto["precio"],
                producto["existencia"],
            )
        except (psycopg.Error, KeyError):
            app.logger.exception("No fue posible modificar el producto.")
            return render_database_error(
                "No se pudo modificar el producto. Verifica la conexión y vuelve a intentarlo."
            )

        return redirect(url_for("productos"))

    return render_template(
        "productos_form.html", producto=producto_existente, datos={}
    )


@app.route("/productos/eliminar/<string:producto_id>", methods=["POST"])
def producto_eliminar(producto_id):
    try:
        ConexionBD().eliminar_producto(producto_id)
    except (psycopg.Error, KeyError):
        app.logger.exception("No fue posible eliminar el producto.")
        return render_database_error(
            "No se pudo eliminar el producto. Verifica la conexión y vuelve a intentarlo."
        )

    return redirect(url_for("productos"))


@app.route("/conectar_bd", methods=["POST"])
def conectar_bd():
    conexion = ConexionBD()
    if conexion.conectar():
        conexion.desconectar()
        return redirect(url_for("productos"))

    return render_database_error("Error al conectar a la base de datos.")


if __name__ == "__main__":
    app.run(port=5050)