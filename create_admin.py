import getpass

from werkzeug.security import generate_password_hash
from database import initialize_database, create_user, get_user_by_username


def main():
    initialize_database()

    print("\n===== MINI-SIEM ADMIN SETUP =====\n")

    username = input("Enter admin username: ").strip()

    if len(username) < 3:
        print("Username must contain at least 3 characters.")
        return

    if get_user_by_username(username):
        print("This username already exists.")
        return

    password = getpass.getpass("Enter admin password: ")
    confirm_password = getpass.getpass("Confirm admin password: ")

    if len(password) < 12:
        print("Password must contain at least 12 characters.")
        return

    if password != confirm_password:
        print("Passwords do not match.")
        return

    password_hash = generate_password_hash(password)

    create_user(
        username=username,
        password_hash=password_hash,
        role="admin"
    )

    print("\nAdmin account created successfully!")
    print("Username:", username)
    print("Role: admin")


if __name__ == "__main__":
    main()