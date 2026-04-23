from flask import Flask, render_template, request, redirect, session, send_file
import sqlite3
import requests

def scan_ip(ip):
    url = f"https://api.shodan.io/shodan/host/{ip}?key={API_KEY}"
    response = requests.get(url)

    results = []

    if response.status_code == 200:
        data = response.json()

        for item in data.get("data", []):
            port = item.get("port")
            service = item.get("product", "unknown")

            risk = "Low"
            if port in [21, 23, 80]:
                risk = "Medium"
            if port in [22, 3389]:
                risk = "High"

            results.append({
                "port": port,
                "service": service,
                "state": "open",
                "risk": risk,
                "explanation": "Detected using Shodan API"
            })

    return results

API_KEY = "pubq0Qs8dm7hOkNkkYyinqRXo2re4f49"
app = Flask(__name__)
app.secret_key = "secret123"


# DATABASE SETUP
conn = sqlite3.connect('scan.db', check_same_thread=False)
cursor = conn.cursor()

cursor.execute('''
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT,
    port INTEGER,
    service TEXT,
    risk TEXT
)
''')

# LOGIN
USERNAME = "admin"
PASSWORD = "1234"

@app.route('/', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        if request.form['username'] == USERNAME and request.form['password'] == PASSWORD:
            session['user'] = USERNAME
            return redirect('/dashboard')
    return render_template('login.html')


# AI EXPLANATION FUNCTION
def explain(port):
    if port == 21:
        return "FTP is not encrypted"
    elif port == 22:
        return "SSH brute force risk"
    elif port == 80:
        return "HTTP is not secure"
    else:
        return "Low risk"

# DASHBOARD
@app.route('/dashboard', methods=['GET', 'POST'])
def dashboard():
    if 'user' not in session:
        return redirect('/')

    results = []

    if request.method == 'POST':
        target = request.form['target']

        results = scan_ip(target)

        for r in results:
            cursor.execute(
                "INSERT INTO scans (ip, port, service, risk) VALUES (?, ?, ?, ?)",
                (target, r["port"], r["service"], r["risk"])
            )
        conn.commit()

    cursor.execute("SELECT * FROM scans")
    history = cursor.fetchall()

    return render_template('index.html', results=results, history=history)

    # GET HISTORY
    cursor.execute("SELECT * FROM scans")
    history = cursor.fetchall()

    return render_template('index.html', results=results, history=history)


# DOWNLOAD REPORT
@app.route('/download')
def download():
    return send_file("final_report.txt", as_attachment=True)


import os

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
