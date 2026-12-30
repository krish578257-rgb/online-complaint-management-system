
import os
import mysql.connector
from dotenv import load_dotenv

load_dotenv()

try:
    db = mysql.connector.connect(
        host=os.getenv("MYSQL_HOST"),
        user=os.getenv("MYSQL_USER"),
        password=os.getenv("MYSQL_PASSWORD"),
        database=os.getenv("MYSQL_DATABASE")
    )

    print("MySQL Connected Successfully!")

    db.close()

except mysql.connector.Error as error:
    print("Connection Failed:", error)
