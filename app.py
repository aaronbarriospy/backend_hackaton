from flask import Flask, render_template, request, jsonify
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash

# Crear la aplicación Flask
app = Flask(__name__)

# -----------------------
# RUTA RAÍZ PARA FRONTEND
# -----------------------
@app.route("/", methods=["GET"])
def pagina_principal():
    return render_template("index.html")


# Nombre del archivo de la base de datos
NOMBRE_BASE_DATOS = "base_datos.db"

# -----------------------
# CONEXIÓN A LA BASE DE DATOS
# -----------------------
def obtener_base_datos():
    conexion = sqlite3.connect(NOMBRE_BASE_DATOS)
    conexion.row_factory = sqlite3.Row
    return conexion

# -----------------------
# CREAR TABLA DE USUARIOS
# -----------------------
def crear_tablas():
    conexion = obtener_base_datos()
    cursor = conexion.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre_usuario TEXT UNIQUE NOT NULL,
            correo TEXT UNIQUE NOT NULL,
            contrasena TEXT NOT NULL
        )
    """)
    conexion.commit()
    conexion.close()

# -----------------------
# REGISTRO DE USUARIOS
# -----------------------
@app.route("/registro", methods=["POST"])
def registrar_usuario():
    datos = request.json
    nombre_usuario = datos.get("nombre_usuario")
    correo = datos.get("correo")
    contrasena = datos.get("contrasena")

    if not nombre_usuario or not correo or not contrasena:
        return jsonify({"error": "Faltan datos obligatorios"}), 400

    contrasena_encriptada = generate_password_hash(contrasena)

    try:
        conexion = obtener_base_datos()
        cursor = conexion.cursor()
        cursor.execute(
            "INSERT INTO usuarios (nombre_usuario, correo, contrasena) VALUES (?, ?, ?)",
            (nombre_usuario, correo, contrasena_encriptada)
        )
        conexion.commit()
        return jsonify({"mensaje": "Usuario registrado correctamente"}), 201

    except sqlite3.IntegrityError:
        return jsonify({"error": "El usuario o el correo ya existen"}), 409

    finally:
        conexion.close()

# -----------------------
# INICIO DE SESIÓN
# -----------------------
@app.route("/login", methods=["POST"])
def iniciar_sesion():
    datos = request.json
    correo = datos.get("correo")
    contrasena = datos.get("contrasena")

    conexion = obtener_base_datos()
    cursor = conexion.cursor()
    cursor.execute("SELECT * FROM usuarios WHERE correo = ?", (correo,))
    usuario = cursor.fetchone()
    conexion.close()

    if usuario and check_password_hash(usuario["contrasena"], contrasena):
        return jsonify({
            "mensaje": "Inicio de sesión exitoso",
            "usuario": {
                "id": usuario["id"],
                "nombre_usuario": usuario["nombre_usuario"],
                "correo": usuario["correo"]
            }
        }), 200

    return jsonify({"error": "Credenciales incorrectas"}), 401

# -----------------------
# INICIAR APLICACIÓN
# -----------------------
if __name__ == "__main__":
    crear_tablas()
    app.run(debug=True)

# -----------------------
# Termina la app
# -----------------------