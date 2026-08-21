from flask import Flask, request, render_template_string, make_response
import time
import os

app = Flask(__name__)

# Basic layout template displaying links and vulnerable forms to the crawler
INDEX_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <title>Mock Vulnerable Web Application</title>
    <style>
        body { font-family: sans-serif; margin: 40px; background: #fafafa; color: #333; }
        .box { border: 1px solid #ddd; padding: 20px; border-radius: 8px; background: #fff; margin-bottom: 20px; }
        h1, h2 { color: #2c3e50; }
        input[type="text"], input[type="url"] { padding: 8px; width: 300px; margin-right: 10px; }
        input[type="submit"] { padding: 8px 15px; cursor: pointer; }
        a { color: #3498db; text-decoration: none; }
        a:hover { text-decoration: underline; }
    </style>
</head>
<body>
    <h1>Security Testing Sandbox App</h1>
    <p>This application contains mock vulnerabilities for WebSecure engine verification.</p>
    
    <div class="box">
        <h2>Reflected XSS Entry</h2>
        <form action="/vulnerable/search" method="GET">
            <input type="text" name="q" placeholder="Search products...">
            <input type="submit" value="Search">
        </form>
    </div>
    
    <div class="box">
        <h2>SQL Injection Item Details</h2>
        <ul>
            <li><a href="/vulnerable/item?id=1">View Product ID #1</a></li>
            <li><a href="/vulnerable/item?id=2">View Product ID #2</a></li>
        </ul>
    </div>
    
    <div class="box">
        <h2>CSRF Vulnerable Login</h2>
        <form action="/vulnerable/login" method="POST">
            <input type="text" name="username" placeholder="Username">
            <input type="text" name="password" placeholder="Password">
            <input type="submit" value="Sign In">
        </form>
    </div>
    
    <div class="box">
        <h2>OS Command Injection Ping Test</h2>
        <form action="/vulnerable/ping" method="POST">
            <input type="text" name="ip" placeholder="127.0.0.1">
            <input type="submit" value="Execute Ping">
        </form>
    </div>
    
    <div class="box">
        <h2>Links Inventory</h2>
        <ul>
            <li><a href="/vulnerable/profile">User Account Profile Info</a></li>
            <li><a href="/safe/about">Safe About Page</a></li>
        </ul>
    </div>
</body>
</html>
"""

@app.route('/')
def index():
    resp = make_response(INDEX_TEMPLATE)
    # Explicitly clear security headers to simulate misconfigured target website
    resp.headers['Server'] = 'VulnerableTargetServer/1.0'
    return resp

@app.route('/safe/about')
def about():
    resp = make_response("<h1>About WebSecure Testing App</h1><p>This is a safe page with no parameters.</p>")
    return resp

@app.route('/vulnerable/search')
def search():
    query = request.args.get('q', '')
    # Vulnerability: Output parameter directly without HTML escaping
    html = f"""
    <h3>Search Results for: {query}</h3>
    <p>0 items matched your search.</p>
    <a href="/">Back to sandbox</a>
    """
    resp = make_response(html)
    return resp

@app.route('/vulnerable/item')
def item():
    item_id = request.args.get('id', '')
    
    # 1. Check for Time-Blind SQLi sleep trigger
    if 'sleep' in item_id.lower() or 'pg_sleep' in item_id.lower():
        time.sleep(4)
        return "Item result delayed."
        
    # 2. Check for Error-Based SQLi syntax trigger
    if "'" in item_id or '"' in item_id or '\\' in item_id:
        # Simulate standard database traceback
        err_msg = 'sqlite3.OperationalError: unrecognized token: "\'" or unclosed quotation mark'
        return err_msg, 500
        
    # 3. Check for Boolean-Based SQLi
    # If the user tries a standard true query (OR 1=1), returns a large user profile
    if '1=1' in item_id or '1"=\x221' in item_id:
        return "<h1>Admin User Inventory Records</h1>" * 30
        
    return f"<h1>Viewing Item Details: Product ID {item_id}</h1><p>This is item content for {item_id}</p><a href='/'>Back</a>"

@app.route('/vulnerable/login', methods=['POST'])
def login():
    # Vulnerability: Accepts form submission without CSRF tokens
    username = request.form.get('username', '')
    resp = make_response(f"<h3>Welcome, User {username}! Session initiated.</h3><a href='/'>Back</a>")
    # Set a session cookie with no SameSite attribute
    resp.set_cookie('session_id', 'vulnerable-session-token-12345')
    return resp

@app.route('/vulnerable/ping', methods=['POST'])
def ping():
    ip = request.form.get('ip', '')
    
    # Vulnerability: Command Injection vector
    # Look for command delimiters like ;, |, &, $
    for marker in [';', '|', '&', '$', '`']:
        if marker in ip:
            if 'id' in ip:
                return "uid=1000(websecure-mock) gid=1000(websecure-mock) groups=1000(websecure-mock) context=default\nping success."
            if 'whoami' in ip:
                return "nt authority\\network service"
            if 'ping' in ip:
                return "ping statistics: 3 packets transmitted, 3 received, 0% packet loss"
                
    return f"Pinging host {ip}... Destination host reached successfully."

@app.route('/vulnerable/profile')
def profile():
    # Vulnerability: Leaks API Keys and PII (SSN) in body
    html = """
    <h2>User Profile Settings</h2>
    <ul>
        <li>Email: dev@websecure-sandbox.local</li>
        <li>AWS Key: AKIAIOSFODNN7EXAMPLE</li>
        <li>Google API Key: AIzaSyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6</li>
        <li>Social Security Number: 666-29-9087</li>
    </ul>
    <a href="/">Back</a>
    """
    resp = make_response(html)
    return resp

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080)
