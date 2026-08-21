"""
generate_book.py - Compile the WebSecure Tutorial Book as PDF
Run: docker compose run --rm scanner python generate_book.py
Output: data/WebSecure_Tutorial_Book.pdf
"""
import os
from reportlab.lib.pagesizes import letter
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, Preformatted, KeepTogether
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.lib.enums import TA_CENTER, TA_LEFT

# Output path
OUTPUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data')
os.makedirs(OUTPUT_DIR, exist_ok=True)
OUTPUT_PATH = os.path.join(OUTPUT_DIR, 'WebSecure_Tutorial_Book.pdf')

doc = SimpleDocTemplate(
    OUTPUT_PATH, pagesize=letter,
    rightMargin=60, leftMargin=60, topMargin=50, bottomMargin=50
)

styles = getSampleStyleSheet()

# Custom styles
cover_title = ParagraphStyle('CoverTitle', parent=styles['Title'],
    fontName='Helvetica-Bold', fontSize=32, leading=38,
    textColor=colors.HexColor('#0f172a'), alignment=TA_CENTER, spaceAfter=10)
cover_sub = ParagraphStyle('CoverSub', parent=styles['Normal'],
    fontName='Helvetica', fontSize=14, leading=18,
    textColor=colors.HexColor('#64748b'), alignment=TA_CENTER, spaceAfter=40)
ch_title = ParagraphStyle('ChTitle', parent=styles['Heading1'],
    fontName='Helvetica-Bold', fontSize=22, leading=26,
    textColor=colors.HexColor('#0f172a'), spaceBefore=0, spaceAfter=12)
ch_subtitle = ParagraphStyle('ChSub', parent=styles['Heading2'],
    fontName='Helvetica-Bold', fontSize=14, leading=18,
    textColor=colors.HexColor('#1e293b'), spaceBefore=14, spaceAfter=8)
body = ParagraphStyle('Body', parent=styles['BodyText'],
    fontName='Helvetica', fontSize=10, leading=14,
    textColor=colors.HexColor('#334155'), spaceAfter=6)
body_bold = ParagraphStyle('BodyBold', parent=body,
    fontName='Helvetica-Bold')
code_style = ParagraphStyle('Code', parent=styles['Code'],
    fontName='Courier', fontSize=7.5, leading=10,
    textColor=colors.HexColor('#e2e8f0'), spaceAfter=4, spaceBefore=2)
bullet = ParagraphStyle('Bullet', parent=body, leftIndent=20,
    bulletIndent=8, spaceBefore=2, spaceAfter=2)
toc_entry = ParagraphStyle('TOC', parent=styles['Normal'],
    fontName='Helvetica', fontSize=11, leading=18,
    textColor=colors.HexColor('#1e293b'), leftIndent=15, spaceAfter=4)
tip_style = ParagraphStyle('Tip', parent=body,
    fontName='Helvetica-Oblique', fontSize=9, leading=12,
    textColor=colors.HexColor('#0e7490'), leftIndent=15, rightIndent=15)

def code_block(code_text):
    """Return a dark-background code block as a Table containing Preformatted text."""
    clean = code_text.strip()
    pre = Preformatted(clean, code_style)
    t = Table([[pre]], colWidths=[6.8*inch])
    t.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#0f172a')),
        ('LEFTPADDING', (0,0), (-1,-1), 10),
        ('RIGHTPADDING', (0,0), (-1,-1), 10),
        ('TOPPADDING', (0,0), (-1,-1), 8),
        ('BOTTOMPADDING', (0,0), (-1,-1), 8),
        ('BOX', (0,0), (-1,-1), 0.5, colors.HexColor('#334155')),
    ]))
    return t

def tip_box(text):
    t = Table([[Paragraph(text, tip_style)]], colWidths=[6.5*inch])
    t.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#ecfeff')),
        ('LEFTPADDING', (0,0), (-1,-1), 12),
        ('RIGHTPADDING', (0,0), (-1,-1), 12),
        ('TOPPADDING', (0,0), (-1,-1), 8),
        ('BOTTOMPADDING', (0,0), (-1,-1), 8),
        ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#06b6d4')),
    ]))
    return t

story = []

# ============== COVER PAGE ==============
story.append(Spacer(1, 120))
story.append(Paragraph("WEBSECURE", cover_title))
story.append(Paragraph("Building an Automated Web Vulnerability Scanner<br/>from Scratch", cover_sub))
story.append(Spacer(1, 30))
story.append(Paragraph("A Step-by-Step Follow-Along Tutorial Book", ParagraphStyle('s', parent=cover_sub, fontSize=12)))
story.append(Spacer(1, 60))

meta = [
    ["Tech Stack", "Python 3.10 &bull; Flask &bull; SQLAlchemy &bull; ReportLab &bull; Docker"],
    ["Audience", "Beginner to Intermediate Python developers"],
    ["Chapters", "11 hands-on chapters covering concepts, logic, and full-stack security tooling"],
]
mt = Table(meta, colWidths=[1.5*inch, 5.0*inch])
mt.setStyle(TableStyle([
    ('FONTNAME', (0,0), (0,-1), 'Helvetica-Bold'),
    ('FONTSIZE', (0,0), (-1,-1), 10),
    ('TEXTCOLOR', (0,0), (-1,-1), colors.HexColor('#334155')),
    ('VALIGN', (0,0), (-1,-1), 'TOP'),
    ('BOTTOMPADDING', (0,0), (-1,-1), 8),
]))
story.append(mt)
story.append(PageBreak())

# ============== TABLE OF CONTENTS ==============
story.append(Paragraph("Table of Contents", ch_title))
story.append(Spacer(1, 10))

chapters = [
    ("Chapter 1", "Foundations of Web Scanning & Project Setup"),
    ("Chapter 2", "HTTP Client & Form Harvesting"),
    ("Chapter 3", "Designing the BFS Web Crawler"),
    ("Chapter 4", "In-Band Vulnerability Detection (SQLi & Command Injection)"),
    ("Chapter 5", "Passive Audits & Client-Side Flaws (XSS, CSRF, Headers)"),
    ("Chapter 6", "Setting Up Persistence with SQLAlchemy & SQLite"),
    ("Chapter 7", "Developing the Coordinator & Async Worker Thread"),
    ("Chapter 8", "Building the REST API & CLI"),
    ("Chapter 9", "Designing the Glassmorphic Frontend Dashboard"),
    ("Chapter 10", "Building the Reporting Subsystem"),
    ("Chapter 11", "Containerization, Mock Sandboxing & Integration Testing"),
]
for num, title in chapters:
    story.append(Paragraph(f"<b>{num}:</b>  {title}", toc_entry))
story.append(PageBreak())

# ============== CHAPTER CONTENT HELPER ==============
def add_chapter(num, title, objective, hook, concepts, steps, summary):
    story.append(Paragraph(f"Chapter {num}", ch_title))
    story.append(Paragraph(title, ch_subtitle))
    story.append(Paragraph(f"<b>Learning Objective:</b> {objective}", body))
    story.append(Spacer(1, 6))
    
    story.append(Paragraph("<b>Why It Matters</b>", ch_subtitle))
    story.append(Paragraph(hook, body))
    story.append(Spacer(1, 6))
    
    story.append(Paragraph("<b>Core Concepts & Logic</b>", ch_subtitle))
    for concept in concepts:
        story.append(Paragraph(concept, body))
        story.append(Spacer(1, 4))
    story.append(Spacer(1, 6))
    
    story.append(Paragraph("<b>Practical Implementation</b>", ch_subtitle))
    for step_title, step_body, step_code in steps:
        story.append(Paragraph(step_title, body_bold))
        story.append(Paragraph(step_body, body))
        if step_code:
            story.append(code_block(step_code))
        story.append(Spacer(1, 4))
        
    story.append(Spacer(1, 6))
    story.append(Paragraph("<b>Chapter Summary</b>", ch_subtitle))
    story.append(Paragraph(summary, body))
    story.append(PageBreak())

# ============== ALL CHAPTERS ==============

add_chapter(1, "Foundations of Web Scanning & Project Setup",
    "Set up the project structure, install dependencies, and create the global configuration manager.",
    "A central configuration file prevents dangerous operations and dynamically updates paths based on whether you are running inside Docker or locally.",
    [
        "Before writing code, we need a plan. A vulnerability scanner requires making many HTTP requests, parsing responses, and storing data. Doing this in a messy codebase will quickly lead to bugs and unmaintainable code.",
        "We organize our code into clear modules: scanning engines, API routes, database models, and a frontend dashboard. This modularity means we can add new vulnerability checks later without rewriting the core application.",
        "We also use a central configuration file. This file controls important settings like the maximum crawl depth or database file path, ensuring our scanner behaves predictably across different environments (like your local laptop vs a Docker container)."
    ],
    [
        ("Step 1: Create the Project Directory Structure",
         "Run mkdir -p to create the nested folder layout matching our modular architecture.",
         "mkdir -p websecure/app/scanner websecure/app/reporting\nmkdir -p websecure/app/templates\nmkdir -p websecure/app/static/css websecure/app/static/js"),
        ("Step 2: Define Dependencies (requirements.txt)",
         "List all required Python packages (like Flask for the web server, SQLAlchemy for the database, and BeautifulSoup for HTML parsing).",
         "Flask>=2.3.0\nSQLAlchemy>=2.0.0\nrequests>=2.29.0\nbeautifulsoup4>=4.12.0\nreportlab>=4.0.0\nclick>=8.1.0\npytest>=7.4.0"),
        ("Step 3: Create config.py",
         "The Config class checks if running inside Docker, resolves the SQLite database path, and defines scanner defaults.",
         "import os\n\nclass Config:\n    SECRET_KEY = os.environ.get('SECRET_KEY', 'dev-key')\n    IS_DOCKER = os.path.exists('/.dockerenv')\n    DATA_DIR = '/app/data' if IS_DOCKER else './data'\n    os.makedirs(DATA_DIR, exist_ok=True)\n    DATABASE_PATH = os.path.join(DATA_DIR, 'websecure.db')\n    SQLALCHEMY_DATABASE_URI = f'sqlite:///{DATABASE_PATH}'\n    DEFAULT_CRAWL_DEPTH = 3\n    DEFAULT_TIMEOUT = 10"),
    ],
    "You set up the workspace, installed dependencies, and created config.py to manage environment detection and safe scanner defaults."
)

add_chapter(2, "HTTP Client & Form Harvesting",
    "Build a safe HTTP request wrapper and learn to extract form input parameters from HTML.",
    "A scanner must handle timeouts, missing servers, and blocked requests gracefully. It also must understand what input fields exist on a page before it can test them.",
    [
        "HTTP (Hypertext Transfer Protocol) is how web browsers and servers communicate. When a user fills out a web form, the browser sends an HTTP request containing those inputs to the server.",
        "To find vulnerabilities, our automated scanner needs to act like a real user. It must send HTTP requests, read the HTML responses, and most importantly, identify where user input goes.",
        "Forms and URL parameters are the primary entry points for attacks like SQL Injection or Cross-Site Scripting (XSS). By reading and parsing the HTML with a library called BeautifulSoup, our scanner can automatically 'harvest' these input fields so we know exactly what to test later."
    ],
    [
        ("Step 1: Create a resilient HTTP Client (utils.py)",
         "Wraps the requests library with a persistent session, custom User-Agent, and safe exception handling that returns None on failure instead of crashing the scanner.",
         "from app.scanner.utils import get_scanner_session, make_request\nsession = get_scanner_session()\nresp = make_request(session, 'http://example.com')\nprint(resp.status_code)  # 200"),
        ("Step 2: Parse HTML Forms with BeautifulSoup",
         "Use BeautifulSoup to find all form tags on a page, extract their action URLs, methods (GET or POST), and the names of all input fields.",
         "from bs4 import BeautifulSoup\nsoup = BeautifulSoup(html, 'html.parser')\nfor form in soup.find_all('form'):\n    print('Action:', form.get('action'))\n    for inp in form.find_all('input'):\n        print('  Field:', inp.get('name'))"),
    ],
    "You built utils.py for safe HTTP communication and learned to harvest form parameters using BeautifulSoup."
)

add_chapter(3, "Designing the BFS Web Crawler",
    "Implement a breadth-first search crawler to map a target website's pages and forms.",
    "A scanner that only tests the homepage misses admin panels, search tools, and registration forms. The crawler must stay within the target domain and respect depth limits.",
    [
        "A target website is like a maze of interconnected pages. A web crawler (or spider) is an automated script that navigates this maze to map it out, finding all the URLs and forms we need to scan.",
        "We use an algorithm called Breadth-First Search (BFS) for crawling. BFS explores all pages at the current 'depth' (e.g., all links on the homepage) before moving deeper (e.g., links on the about page). This ensures we find the most important, top-level pages first and don't get lost in infinitely deep, irrelevant paths.",
        "A crucial concept in crawling is 'URL Canonicalization'. This means normalizing URLs so we don't visit the exact same page twice just because the link looked slightly different (e.g., 'http://example.com' vs 'http://example.com/')."
    ],
    [
        ("Step 1: URL Canonicalization",
         "Normalize relative paths, strip anchor tags (#), and lowercase domains to prevent duplicate visits.",
         "import urllib.parse\ndef canonicalize_url(url, base_url):\n    resolved = urllib.parse.urljoin(base_url, url)\n    parsed = urllib.parse.urlparse(resolved)\n    return urllib.parse.urlunparse((\n        parsed.scheme, parsed.netloc.lower(),\n        parsed.path, parsed.params,\n        parsed.query, ''))\n"),
        ("Step 2: BFS Queue Loop",
         "Use collections.deque to store (url, depth) tuples. Pop from the front, fetch the page, extract child links, and enqueue them if they are on the same domain and under the max depth.",
         "from collections import deque\nqueue = deque([(seed_url, 0)])\nvisited = set()\nwhile queue:\n    url, depth = queue.popleft()\n    if url in visited or depth > max_depth:\n        continue\n    visited.add(url)\n    # fetch, parse links, enqueue children"),
    ],
    "You built a robust BFS crawler that maps target sites while staying within domain boundaries and depth limits."
)

add_chapter(4, "In-Band Vulnerability Detection (SQLi & Command Injection)",
    "Write active testing modules for SQL Injection and OS Command Injection.",
    "SQLi and Command Injection are critical web vulnerabilities. They allow attackers to read databases or execute shell commands directly on the server.",
    [
        "SQL Injection (SQLi) occurs when user input is unsafely embedded directly into a database query. Attackers can manipulate the input to change the query's logic, potentially reading, modifying, or deleting sensitive data.",
        "We detect SQLi in three different ways:",
        "1) Error-based: We inject special characters like a single quote (`'`). If the website returns a raw database error message (like 'syntax error'), we know the input broke the query.",
        "2) Boolean-blind: We inject mathematical truths (`1=1`) and falsehoods (`1=2`). If the page content changes drastically between the two, it means the database is evaluating our injected logic.",
        "3) Time-blind: We inject commands that tell the database to pause (e.g., `SLEEP(4)`). If the server takes exactly 4 seconds longer to respond, we know our query executed.",
        "OS Command Injection is similar, but the input is passed to a server's command-line terminal. We test this by injecting shell operators like `;` or `|` followed by safe commands (like `ping` or `whoami`)."
    ],
    [
        ("Step 1: Error-Based SQLi Implementation",
         "Inject characters and check if the response contains known database error signatures (e.g. sqlite3.OperationalError).",
         "SQL_ERROR_SIGNATURES = [\n    'sqlite3.operationalerror',\n    'you have an error in your sql syntax',\n    'unclosed quotation mark',\n]\n# Inject payload, check if signature in response"),
        ("Step 2: Boolean-Blind SQLi Implementation",
         "Compare response lengths for TRUE and FALSE conditions against a baseline length. Large structural size differences indicate successful injection.",
         "true_payload = \"' OR 1=1 --\"\nfalse_payload = \"' AND 1=2 --\"\n# if abs(true_len - base_len) < 50\n#    and abs(false_len - base_len) > 100: VULNERABLE"),
        ("Step 3: Time-Blind SQLi Implementation",
         "Inject database sleep functions and measure the HTTP response time. A noticeable delay confirms execution.",
         "sleep_payloads = [\n    (\"' OR SLEEP(4) --\", 4),  # MySQL\n    (\"'; SELECT PG_SLEEP(4);--\", 4),  # PostgreSQL\n]\n# if elapsed >= duration: VULNERABLE"),
    ],
    "You implemented three advanced SQLi detection techniques and OS Command Injection testing logic."
)

add_chapter(5, "Passive Audits & Client-Side Flaws (XSS, CSRF, Headers)",
    "Build detection modules for Reflected XSS, CSRF token validation, and HTTP security header compliance.",
    "Client-side vulnerabilities compromise the users visiting the site rather than the server itself. XSS steals session cookies, CSRF forces unwanted actions, and missing headers leave users exposed.",
    [
        "While SQLi attacks the server's database, client-side attacks target the user's web browser.",
        "Cross-Site Scripting (XSS) happens when a website takes user input (like a search query) and displays it back on the screen without 'escaping' or neutralizing HTML characters. Attackers can submit malicious JavaScript. If the site displays it as raw code, the victim's browser will execute it, potentially stealing their login session.",
        "Cross-Site Request Forgery (CSRF) tricks a logged-in user's browser into performing unwanted actions (like transferring money or changing an email) on a different website. Websites prevent this using secret, unpredictable 'CSRF Tokens' in forms. Our scanner checks if these tokens exist.",
        "Finally, Security Headers are instructions the server sends to the browser (like 'don't allow this page to be embedded in an iframe'). We passively check if the server is missing these best-practice instructions."
    ],
    [
        ("Step 1: Reflected XSS Scanner",
         "Inject script tags. If the payload appears verbatim in the response HTML (unescaped), it means the browser will execute it. Flag as High severity.",
         "XSS_PAYLOADS = [\n    '<script>alert(1)</script>',\n    '<img src=x onerror=alert(1)>',\n]\n# if payload in response.text: VULNERABLE"),
        ("Step 2: CSRF Token Checker",
         "Inspect HTML POST forms for anti-CSRF token hidden input fields.",
         "CSRF_TOKEN_NAMES = [\n    'csrf_token', 'csrftoken',\n    '_token', 'authenticity_token'\n]\n# if no token field found in POST form: VULNERABLE"),
        ("Step 3: Security Headers Auditor",
         "Validate the HTTP response headers against an industry-standard checklist.",
         "SECURITY_HEADERS = {\n    'Content-Security-Policy': 'Medium',\n    'Strict-Transport-Security': 'Medium',\n    'X-Frame-Options': 'Low',\n    'X-Content-Type-Options': 'Low',\n    'Referrer-Policy': 'Low'\n}"),
    ],
    "You completed the passive and client-side scanning suite covering XSS, CSRF, and security header compliance."
)

add_chapter(6, "Setting Up Persistence with SQLAlchemy & SQLite",
    "Model scan sessions, crawled URLs, vulnerabilities, and analytics using ORM tables.",
    "Without persistence, scan results vanish when Python exits. An ORM lets us save progress in real-time and query historical trends.",
    [
        "When our scanner finds a vulnerability, we need to save it permanently so the user can review it later. If we just stored data in Python variables, it would all be erased the moment the program closes.",
        "We use SQLite as our database because it stores everything in a simple local file, requiring no complex server setup.",
        "To talk to the database easily, we use an Object-Relational Mapper (ORM) called SQLAlchemy. Instead of writing raw SQL code, an ORM allows us to define our database tables as normal Python classes (Models), and automatically translates our Python code into SQL."
    ],
    [
        ("Step 1: Database Connection Setup (database.py)",
         "Configure the SQLAlchemy engine. We use check_same_thread=False because our web server and our background scanning thread both need to access the database simultaneously.",
         "from sqlalchemy import create_engine\nfrom sqlalchemy.orm import scoped_session, sessionmaker\n\nengine = create_engine(uri,\n    connect_args={'check_same_thread': False})\ndb_session = scoped_session(\n    sessionmaker(bind=engine))"),
        ("Step 2: Define Schema Models (models.py)",
         "Create Python classes for Scan (session logs), CrawledUrl (page inventory), Vulnerability (findings), and Analytics (risk scores).",
         "class Scan(Base):\n    __tablename__ = 'scans'\n    id = Column(Integer, primary_key=True)\n    target_url = Column(String(512))\n    status = Column(String(50), default='pending')\n    # relationships to CrawledUrl, Vulnerability, Analytics"),
    ],
    "You established the persistent database layer with multi-thread safe SQLite connections and relational ORM models."
)

add_chapter(7, "Developing the Coordinator & Async Worker Thread",
    "Orchestrate the crawler and scanner plugins, calculate risk scores, and run tasks in background threads.",
    "A scan can take several minutes. Running it synchronously inside a web request would freeze the web server. We need an asynchronous background worker.",
    [
        "A full vulnerability scan is a heavy, time-consuming process. It involves crawling hundreds of pages and sending thousands of test payloads.",
        "If a user clicks 'Start Scan' on a website and the web server tries to run the scan immediately, the web page will freeze and eventually time out.",
        "To solve this, we use Asynchronous Worker Threads. When a scan starts, the server immediately replies 'Scan Started', but the actual work is handed off to a background thread. This allows the web server to stay fast and responsive.",
        "The Coordinator (`scan_worker`) is the brain of the operation. It first runs the Crawler to get a list of URLs, then feeds those URLs one by one into the various scanning modules (SQLi, XSS, etc.), saving results to the database as it goes."
    ],
    [
        ("Step 1: Sensitive Data Exposure Check",
         "Before finalizing the coordinator, add a module that uses Regular Expressions (Regex) to scan HTTP responses for leaked secrets like AWS Keys or SSNs.",
         "SENSITIVE_PATTERNS = {\n    'AWS Access Key': r'AKIA[0-9A-Z]{16}',\n    'SSH Private Key': r'-----BEGIN.*PRIVATE KEY-----',\n    'SSN': r'\\b\\d{3}-\\d{2}-\\d{4}\\b',\n}"),
        ("Step 2: Engine Coordinator Logic (engine.py)",
         "Write the scan_worker() function. It handles Phase 1 (crawl), Phase 2 (run enabled modules per URL), deduplicates findings so we don't spam the user, and Phase 3 (calculate a CVSS-style risk score capped at 10.0).",
         "def calculate_risk_score(critical, high, medium, low):\n    raw = (critical*5.0) + (high*3.5) +\n          (medium*2.0) + (low*0.5)\n    return min(10.0, raw)"),
    ],
    "You built the central coordinator that ties crawling and scanning into an asynchronous, database-persisting pipeline."
)

add_chapter(8, "Building the REST API & CLI",
    "Expose scanner controls through HTTP JSON endpoints and a terminal-based Click CLI.",
    "Different users interact with tools differently. Developers often prefer command-line interfaces (CLI), while managers and analysts prefer web dashboards.",
    [
        "Now that the scanning engine works, we need a way for users to control it. We will build two interfaces that talk to our engine.",
        "1) A REST API: This is a set of web URLs (like `/api/scan/start`) that return data in JSON format instead of HTML. The frontend dashboard will communicate with these API endpoints behind the scenes to start scans and fetch results.",
        "2) A Command Line Interface (CLI): Built using the Python `click` library, this allows users to run scans directly from their terminal without opening a web browser. This is perfect for integrating the scanner into automated CI/CD pipelines."
    ],
    [
        ("Step 1: Flask REST API (routes.py)",
         "Create HTTP routes to handle: listing history, starting scans, polling progress, and fetching findings. Note the use of `threading.Thread` to spawn the background worker.",
         "@main_bp.route('/api/scan/start', methods=['POST'])\ndef start_scan():\n    # Create Scan record in DB, then:\n    thread = threading.Thread(\n        target=scan_worker,\n        args=(scan_id, target_url, config))\n    thread.daemon = True\n    thread.start()"),
        ("Step 2: Click CLI (cli.py)",
         "Write a Python script that uses `click` to parse terminal arguments, runs the engine synchronously, and prints a formatted summary to the console.",
         "python cli.py scan http://example.com \\\n    --depth 2 --output results.json"),
    ],
    "You built REST API endpoints for dashboard bindings and a synchronous CLI wrapper for terminal and CI/CD workflows."
)

add_chapter(9, "Designing the Glassmorphic Frontend Dashboard",
    "Build an interactive UI with dark-mode CSS, real-time polling, and Chart.js dashboards.",
    "A powerful scanner is useless if its results are unreadable. A modern, interactive dashboard makes security data engaging, accessible, and actionable.",
    [
        "The frontend is what the user actually sees. We want it to look professional and modern, so we're using a design style called 'Glassmorphism' — this features dark backgrounds with semi-transparent, blurred panels that look like frosted glass.",
        "Because our scans run in the background (as built in Chapter 7), the webpage needs a way to update the user on the scan's progress without forcing them to refresh the page.",
        "We achieve this using JavaScript 'Polling'. We set a timer that asks our REST API (built in Chapter 8) for the latest scan status every 2 seconds. When the scan finishes, JavaScript automatically updates the screen and draws beautiful graphs using Chart.js."
    ],
    [
        ("Step 1: Glassmorphic CSS (style.css)",
         "Define CSS variables for theme consistency. Use backdrop-filter: blur() on glass-panel containers to create the frosted effect.",
         ":root {\n    --bg-dark: #090d16;\n    --card-bg: rgba(17, 25, 40, 0.65);\n    --cyan-glow: #06b6d4;\n}\n.glass-panel {\n    background: var(--card-bg);\n    backdrop-filter: blur(12px);\n    border: 1px solid rgba(255,255,255,0.08);\n}"),
        ("Step 2: Dashboard Real-time Polling (app.js)",
         "Write JavaScript that uses the fetch() API and setInterval() to continuously poll the backend for updates and dynamically update the HTML DOM.",
         "// Poll scan status every 2 seconds\nactiveScanInterval = setInterval(async () => {\n    const resp = await fetch(\n        `/api/scan/status/${scanId}`);\n    const data = await resp.json();\n    // Update UI elements on screen\n}, 2000);"),
    ],
    "You built a fully functional glassmorphic frontend with Chart.js integration and real-time scan monitoring."
)

add_chapter(10, "Building the Reporting Subsystem",
    "Compile database records into downloadable JSON, HTML, and professional PDF reports.",
    "Scan results must be portable. JSON is for automation, HTML for wikis, and PDF for executive review boards.",
    [
        "While a web dashboard is great for immediate review, security audits ultimately require shareable documents.",
        "If a developer needs to fix a bug, they might want a JSON file they can feed into their bug-tracking software. If a manager needs to present the security posture to executives, they need a clean, professional PDF.",
        "To generate PDFs programmatically in Python, we use a library called ReportLab. ReportLab uses a concept called 'Flowables' (like Paragraphs, Tables, and Spacers). You append these elements to a 'story' list, and the library automatically handles formatting, page breaks, and drawing the final PDF."
    ],
    [
        ("Step 1: ReportLab Flowable Model",
         "Understand how PDFs are built by appending objects to a story list. doc.build(story) compiles the final binary file.",
         "doc = SimpleDocTemplate('report.pdf',\n    pagesize=letter)\nstory = []\nstory.append(Paragraph('Title', title_style))\nstory.append(Table(data, colWidths=[...]))\ndoc.build(story)"),
        ("Step 2: Multi-Format Dispatch (generator.py)",
         "Write a function that branches based on the requested format. JSON dumps a dictionary, HTML renders a Jinja2 template, and PDF builds flowables with severity-colored table rows and dark-background evidence blocks.",
         "# Severity color-coding for PDF tables\nSEVERITY_COLORS = {\n    'Critical': '#fee2e2',\n    'High': '#ffedd5',\n    'Medium': '#fef9c3',\n    'Low': '#dbeafe'\n}"),
    ],
    "You built a multi-format report compiler producing JSON, standalone HTML, and professional PDF audit documents."
)

add_chapter(11, "Containerization, Mock Sandboxing & Integration Testing",
    "Containerize the system with Docker Compose, build a vulnerable sandbox, and verify with pytest.",
    "Docker eliminates 'it works on my machine' problems. A controlled sandbox lets us verify scanner correctness safely and legally.",
    [
        "Deploying complex software can be a nightmare of conflicting versions and missing dependencies. Docker solves this by packaging our entire application (code, Python, dependencies, and OS settings) into a standardized, isolated container.",
        "Furthermore, we need a way to test if our scanner actually works. Scanning real, live websites on the internet without permission is illegal and unethical.",
        "To solve this, we build a 'Mock Target' — a small web app specifically designed with intentional vulnerabilities. We deploy this mock app alongside our scanner using Docker Compose. Finally, we write automated tests using `pytest` to mathematically guarantee our scanner finds the intentional bugs every single time."
    ],
    [
        ("Step 1: Mock Vulnerable Target (mock_target/app.py)",
         "Create a small Flask app that deliberately implements: Reflected XSS (unescaped output), Error-based SQLi (simulated traceback), CSRF (no tokens), and Command Injection (shell delimiters).",
         "@app.route('/vulnerable/search')\ndef search():\n    query = request.args.get('q', '')\n    # VULNERABLE: raw output without escaping\n    return f'Results for: {query}'"),
        ("Step 2: Docker Compose Orchestration",
         "Define two services on a shared internal network: the scanner (port 5000) and the target-vulnerable-app (port 8080).",
         "docker compose up --build\n# Scanner:  http://localhost:5000\n# Target:   http://localhost:8080\n# Internal: http://target-vulnerable-app:8080"),
        ("Step 3: Automated Test Suite (pytest)",
         "Write test cases using the `unittest.mock` library to simulate DB sessions and HTTP calls. Run them in the container to verify the engine.",
         "docker compose run --rm scanner pytest -v\n# Expected: 85 passed, 0 failed"),
    ],
    "You containerized the full system, built a safe testing sandbox, and verified correctness with a comprehensive pytest suite."
)

# ============== APPENDIX ==============
story.append(Paragraph("Appendix: Project File Listing", ch_title))
story.append(Spacer(1, 10))

file_list = [
    ("config.py", "Global configuration and environment detection"),
    ("run.py", "Flask application runner"),
    ("cli.py", "Click-based CLI scanner wrapper"),
    ("Dockerfile", "Scanner container image definition"),
    ("docker-compose.yml", "Multi-service orchestration"),
    ("requirements.txt", "Python dependency list"),
    ("app/__init__.py", "Flask app factory"),
    ("app/database.py", "SQLAlchemy engine and session setup"),
    ("app/models.py", "ORM schema models (5 tables)"),
    ("app/routes.py", "REST API endpoint handlers"),
    ("app/scanner/utils.py", "HTTP session and safe request wrapper"),
    ("app/scanner/crawler.py", "BFS web crawler"),
    ("app/scanner/engine.py", "Scan coordinator and worker thread"),
    ("app/scanner/sql_injection.py", "SQLi detection (3 techniques)"),
    ("app/scanner/xss.py", "Reflected XSS detection"),
    ("app/scanner/csrf.py", "CSRF token and cookie auditor"),
    ("app/scanner/headers.py", "Security headers compliance checker"),
    ("app/scanner/sensitive_data.py", "Data exposure and command injection"),
    ("app/reporting/generator.py", "PDF/HTML/JSON report compiler"),
    ("app/templates/index.html", "Dashboard UI template"),
    ("app/static/css/style.css", "Glassmorphic dark-mode stylesheet"),
    ("app/static/js/app.js", "Frontend controller and Chart.js logic"),
    ("mock_target/app.py", "Deliberately vulnerable sandbox app"),
]

rows = [["File", "Description"]]
for f, d in file_list:
    rows.append([f, d])

ft = Table(rows, colWidths=[2.8*inch, 4.2*inch])
ft.setStyle(TableStyle([
    ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#0f172a')),
    ('TEXTCOLOR', (0,0), (-1,0), colors.white),
    ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
    ('FONTSIZE', (0,0), (-1,-1), 9),
    ('FONTNAME', (0,1), (0,-1), 'Courier'),
    ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#cbd5e1')),
    ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
    ('BOTTOMPADDING', (0,0), (-1,-1), 5),
    ('TOPPADDING', (0,0), (-1,-1), 5),
]))
story.append(ft)

# Build the PDF
print(f"Compiling PDF to: {OUTPUT_PATH}")
doc.build(story)
print(f"Book successfully generated: {OUTPUT_PATH}")
