# **ROLE:**

You are a professional Python developer who specializes in secure authentication systems.

# **TASK:**

Create a Python function called validate\_login that securely validates user login details.

# **REQUIREMENTS:**

1. Accept email and password as input parameters.  
2. Validate the email format using regular expressions.  
3. Validate the password to ensure it meets basic security requirements.  
4. Use bcrypt to securely hash passwords with a cost factor of 12\.  
5. Include rate limiting to prevent repeated login attempts and brute-force attacks.  
6. Handle missing email, missing password and invalid input.  
7. Display appropriate error messages for different validation failures without revealing sensitive authentication details.  
8. Use try-except blocks to handle unexpected errors gracefully.  
9. Follow Python PEP 8 coding standards.  
10. Include a detailed docstring explaining parameters, return values and exceptions.  
11. Never store or display plain-text passwords.  
12. Include comments explaining important security steps.

# **OUTPUT:**

* Generate complete and executable Python code.  
* Include the required library imports.  
* Explain how the function works.  
* Provide a simple example of using the function.  
* Follow security best practices.

Output

import re  
import bcrypt  
import time

\# Store registered users (demo only)  
users \= {}

\# Store login attempts  
login\_attempts \= {}

MAX\_ATTEMPTS \= 5  
LOCK\_TIME \= 60

def validate\_login(email, password):  
    """  
    Validate user login details securely.

    Parameters:  
        email (str): User email address.  
        password (str): User password.

    Returns:  
        str: Login success or error message.  
    """

    try:  
        \# Check for missing inputs  
        if not email:  
            return "Email is required."

        if not password:  
            return "Password is required."

        \# Validate email format  
        pattern \= r'^\[\\w.-\]+@\[\\w.-\]+\\.\[a-zA-Z\]{2,}\$'

        if not re.match(pattern, email):  
            return "Invalid email format."

        \# Validate password length  
        if len(password) \< 8:  
            return "Password must contain at least 8 characters."

        \# Check rate limiting  
        current\_time \= time.time()

        if email in login\_attempts:  
            attempts, last\_attempt \= login\_attempts\[email\]

            if attempts \>= MAX\_ATTEMPTS:  
                if current\_time \- last\_attempt \< LOCK\_TIME:  
                    return "Too many attempts. Try again later."  
                else:  
                    login\_attempts\[email\] \= (0, current\_time)

        \# Check whether user exists  
        if email not in users:  
            return "Invalid email or password."

        \# Verify password against stored bcrypt hash  
        stored\_hash \= users\[email\]

        if bcrypt.checkpw(password.encode(), stored\_hash):  
            login\_attempts\[email\] \= (0, current\_time)  
            return "Login successful\!"

        \# Update failed login attempts  
        attempts \= login\_attempts.get(email, (0, 0))\[0\] \+ 1  
        login\_attempts\[email\] \= (attempts, current\_time)

        return "Invalid email or password."

    except Exception:  
        return "An unexpected error occurred."

\# Register a demo user with a bcrypt hash  
email \= "rohith@gmail.com"  
password \= "Rohith@123"

salt \= bcrypt.gensalt(rounds=12)  
users\[email\] \= bcrypt.hashpw(password.encode(), salt)

\# Get login details  
user\_email \= input("Enter email: ")  
user\_password \= input("Enter password: ")

\# Validate login  
result \= validate\_login(user\_email, user\_password)

print(result)

