import os

def process_data(user_input):
    # SECURITY ISSUE 1: Using eval on untrusted user input (AST Agent and SAST Agent should catch this)
    result = eval(user_input)
    print(result)

def connect_to_db():
    # SECURITY ISSUE 2: Hardcoded AWS secret (Secret Agent / Trufflehog should catch this)
    aws_access_key = "AKIAIOSFODNN7EXAMPLE"
    aws_secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    
    # SECURITY ISSUE 3: Hardcoded database password
    db_password = "super_secret_password_123"
    print(f"Connecting with {aws_access_key} and {db_password}")

if __name__ == "__main__":
    process_data("1 + 1")
    connect_to_db()
