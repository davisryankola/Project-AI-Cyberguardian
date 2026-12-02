# AI Cyberguardian

A web-based phishing simulation, threat detection, and employee security awareness platform built with Python and Flask. Developed as a Diploma in Information Technology project at Mount Kenya University (MKU), AI Cyberguardian helps organizations test employee resilience against social engineering and evaluate suspicious emails and links in real time.

## Key Features

* **Phishing & Link Risk Scanner:** Inspects suspicious email text and URLs for phishing indicators, suspicious domains, and social engineering patterns to generate a real-time risk score.
* **Simulated Phishing Campaigns:** Dispatches realistic phishing test emails via EmailJS paired with a verification trap landing page to measure user susceptibility.
* **Employee & Admin Dashboards:** Supports role-based login with administrative controls to manage employee accounts, assign departments, reset credentials, and monitor training status.
* **Security Awareness Feedback:** Guides employees through identifying red flags immediately after interacting with a simulated phishing scenario.

## Tech Stack

* **Backend:** Python, Flask, SQLite
* **Frontend:** HTML5, CSS3, JavaScript
* **Services & Hosting:** EmailJS, GitHub Pages (simulation landing page)

## Project Structure

```text
ai-cyberguardian/
├── app.py              # Main Flask application, authentication, and scanning routes
├── requirements.txt    # Python package dependencies
├── templates/          # HTML templates for login, admin panel, scanner, and dashboards
└── .gitignore          # Excludes virtual environment, local database, and cache files
```

## Local Setup & Installation

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/davisryankola/ai-cyberguardian.git](https://github.com/davisryankola/ai-cyberguardian.git)
   cd ai-cyberguardian
   ```

2. **Create and activate a virtual environment:**
   ```bash
   # Windows
   python -m venv venv
   venv\Scripts\activate

   # Linux / macOS
   python3 -m venv venv
   source venv/bin/activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Start the Flask server:**
   ```bash
   python app.py
   ```

5. Open `http://127.0.0.1:5000` in your browser.

## Author

**Davis Ryan Kola**  
GitHub: [@davisryankola](https://github.com/davisryankola)
