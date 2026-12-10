import os

import psycopg
from psycopg.rows import dict_row
from dotenv import load_dotenv


PRODUCT_COLUMNS = """
    clave,
    rtrim(descripcion) AS descripcion,
    rtrim(unidad) AS unidad,
    precio::numeric AS precio,
    rtrim(existencia) AS existencia
"""


class ConexionBD:
    def __init__(self):
        self.conexion = None

    def _crear_conexion(self):
        load_dotenv()
        return psycopg.connect(
            host=os.environ["DB_HOST"],
            port=os.environ["DB_PORT"],
            user=os.environ["DB_USER"],
            password=os.environ["DB_PASSWORD"],
            dbname=os.environ["DB_NAME"],
            row_factory=dict_row,
        )

    def conectar(self):
        try:
            self.conexion = self._crear_conexion()
            print("Conexión exitosa a la base de datos.")
            return True
        except (psycopg.Error, KeyError) as error:
            error_text = str(error).encode("ascii", "backslashreplace").decode("ascii")
            print("Error al conectar a la base de datos:", error_text)
            return False

    def autenticar_usuario(self, nickname, password):
        with self._crear_conexion() as conexion:
            with conexion.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT nickname, name
                    FROM mantenimiento.usuario
                    WHERE nickname = %s AND password = %s
                    """,
                    (nickname, password),
                )
                return cursor.fetchone()

    def consultar_productos(self):
        with self._crear_conexion() as conexion:
            with conexion.cursor() as cursor:
                cursor.execute(
                    f"SELECT {PRODUCT_COLUMNS} "
                    "FROM inventarios.fn_consultar_productos()"
                )
                return cursor.fetchall()

    def buscar_producto(self, clave):
        with self._crear_conexion() as conexion:
            with conexion.cursor() as cursor:
                cursor.execute(
                    f"SELECT {PRODUCT_COLUMNS} "
                    "FROM inventarios.fn_buscar_producto(%s)",
                    (clave,),
                )
                return cursor.fetchone()

    def insertar_producto(self, clave, descripcion, unidad, precio, existencia):
        with self._crear_conexion() as conexion:
            with conexion.cursor() as cursor:
                cursor.execute(
                    "CALL inventarios.sp_insertar_producto(%s, %s, %s, %s::money, %s)",
                    (clave, descripcion, unidad, precio, existencia),
                )

    def modificar_producto(self, clave, descripcion, unidad, precio, existencia):
        with self._crear_conexion() as conexion:
            with conexion.cursor() as cursor:
                cursor.execute(
                    "CALL inventarios.sp_modificar_producto(%s, %s, %s, %s::money, %s)",
                    (clave, descripcion, unidad, precio, existencia),
                )

    def eliminar_producto(self, clave):
        with self._crear_conexion() as conexion:
            with conexion.cursor() as cursor:
                cursor.execute(
                    "CALL inventarios.sp_eliminar_producto(%s)",
                    (clave,),
                )

    def desconectar(self):
        if self.conexion:
            self.conexion.close()
            self.conexion = None
            print("Conexión cerrada.")

    def obtener_conexion(self):
        return self.conexion