import os
import mysql.connector
from mysql.connector import errorcode
from flask import Flask, request, jsonify, send_file, redirect, session, url_for
from flask_session import Session
from werkzeug.security import generate_password_hash, check_password_hash



app = Flask(__name__)




app.config["SECRET_KEY"] = "replace-me-with-a-new-random-string"
app.config["SESSION_TYPE"] = "filesystem" 
Session(app)


app.config['MYSQL_HOST'] = 'localhost'
app.config['MYSQL_USER'] = 'root' 
app.config['MYSQL_PASSWORD'] = 'Shantan309!!!' 

app.config['MYSQL_DB'] = 'ai_health_db'



def get_db_connection():
    """Establishes a connection to the MySQL database."""
    try:
        conn = mysql.connector.connect(
            host=app.config['MYSQL_HOST'],
            user=app.config['MYSQL_USER'],
            password=app.config['MYSQL_PASSWORD'],
            database=app.config['MYSQL_DB']
        )
        return conn
    except mysql.connector.Error as err:
        print(f"Error connecting to database: {err}")
        return None


if not os.path.exists("login.html") or not os.path.exists("index.html"):
    print("="*50)
    print("ERROR: Missing HTML files!")
    print("Please make sure 'login.html' and 'index.html' are in the")
    print("same directory as this 'app.py' file.")
    print("="*50)
    exit()




@app.route("/")
def main_app(): 
    """
    This is the main route.
    It checks if the user is logged in via the session.
    """
    if not session.get("logged_in"):
        return send_file("login.html")
    
    return send_file("index.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("main_app")) 




@app.route("/signup", methods=["POST"])
def signup():
    """
    Handles the /signup fetch request and saves to MySQL.
    """
    data = request.get_json()
    username = data.get("username")
    password = data.get("password")

    if not username or not password:
        return jsonify({"success": False, "message": "Username and password are required."}), 400

    
    hashed_password = generate_password_hash(password)

    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        if conn is None:
            return jsonify({"success": False, "message": "Database connection error."}), 500
        
        cursor = conn.cursor()
        
        
        query = "INSERT INTO users (username, password) VALUES (%s, %s)"
        cursor.execute(query, (username, hashed_password))
        conn.commit()
        
        print(f"New user created: {username}")
        return jsonify({"success": True})

    except mysql.connector.Error as err:
        if err.errno == errorcode.ER_DUP_ENTRY:
            
            return jsonify({"success": False, "message": "Username already exists."}), 409
        else:
            print(f"Database error: {err}")
            return jsonify({"success": False, "message": "An error occurred."}), 500
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


@app.route("/login", methods=["POST"])
def login():
    """
    Handles the /login fetch request and checks against MySQL.
    """
    data = request.get_json()
    username = data.get("username")
    password = data.get("password")

    if not username or not password:
        return jsonify({"success": False, "message": "Username and password are required."}), 400

    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        if conn is None:
            return jsonify({"success": False, "message": "Database connection error."}), 500
        
       
        cursor = conn.cursor(dictionary=True)
        
        
        query = "SELECT * FROM users WHERE username = %s"
        cursor.execute(query, (username,))
        user = cursor.fetchone()

        
        if user and check_password_hash(user['password'], password):
            
            session["logged_in"] = True
            session["username"] = user['username']
            print(f"User logged in: {username}")
            
            return jsonify({"success": True})
        else:
            
            return jsonify({"success": False, "message": "Invalid username or password."}), 401

    except mysql.connector.Error as err:
        print(f"Database error: {err}")
        return jsonify({"success": False, "message": "An error occurred."}), 500
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


if __name__ == "__main__":
    print("Starting Flask server...")
    print("Your app will be available at: http://127.0.0.1:5000")
    app.run(debug=True, port=5000)
    #python app.py