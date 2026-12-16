
from getpass import getpass

from sentinelx.database import initialize_database, create_user


# Prepare the database
initialize_database()

print("\nSENTINELX - TEST ACCOUNT SETUP")

# Collect test account details securely
username = input("Enter test username: ").strip()
password = getpass("Enter test password: ")
confirm_password = getpass("Confirm test password: ")

# Validate the account details
if not username or not password:
    print("Username and password cannot be empty.")

elif password != confirm_password:
    print("Passwords do not match.")

else:
    # Save the account with a hashed password
    if create_user(username, password):
        print("Test account created successfully.")
    else:
        print("That username already exists.")
