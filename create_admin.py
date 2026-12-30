
import os
import mysql.connector

from dotenv import load_dotenv
from werkzeug.security import generate_password_hash
from getpass import getpass

load_dotenv()

name = input("Enter Admin Name: ")
email = input("Enter Admin Email: ")
password = getpass("Enter Admin Password: ")

db = mysql.connector.connect(
    host=os.getenv("MYSQL_HOST"),
    user=os.getenv("MYSQL_USER"),
    password=os.getenv("MYSQL_PASSWORD"),
    database=os.getenv("MYSQL_DATABASE")
)

cursor = db.cursor()

hashed_password = generate_password_hash(password)

query = """
INSERT INTO admins (name, email, password)
VALUES (%s, %s, %s)
"""

cursor.execute(query, (name, email, hashed_password))

db.commit()

print("Admin Account Created Successfully!")

cursor.close()
db.close()
