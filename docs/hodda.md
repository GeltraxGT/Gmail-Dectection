
i want it to be an extension that can work in chrome
Perfect. That changes the architecture significantly. Instead of building a standalone cybersecurity dashboard, you should build a Chrome Extension for AI-Powered Email Threat Detection and Digital Forensics.
I recommend making it a Chrome extension that works directly while users browse their email, particularly Gmail, with a separate investigation dashboard that opens when deeper forensic analysis is needed.
1. Product concept
MailGuard AI
Proposed product concept
Chrome Extension
Inside a CEO Phishing Attack: What It Reveals About Human Risk
Core experience
A user opens an email in Gmail. The extension automatically analyzes it, identifies suspicious indicators, and displays a security assessment directly inside the email interface.
The user can then open a detailed investigation containing IOCs, threat intelligence, forensic evidence and AI-generated findings.
2. How the extension should work
I recommend three main interfaces.
A. Chrome extension popup
ZeroTrust Dashboard Extension – Consigue esta extensión para 🦊 Firefox (es-ES)
This opens when the user clicks the extension icon.
Features:
Overall protection status.
Scan current email.
Quick URL checker.
Recent threats detected.
Security settings.
Open investigation dashboard.
B. Gmail integrated security panel
InboxGuard | Devpost
This is the most important interface.
When a user opens an email, show an integrated security panel:
High Risk Threat assessment.
Phishing probability and confidence.
Sender authentication status.
Suspicious URLs.
Attachment risk.
Sender/domain reputation.
Analyze email button.
View forensic details button.
C. Full investigation dashboard
ThreatQuotient :: Behance
Opens in a dedicated extension tab.
Features:
Complete email analysis.
IOC extraction.
IP geolocation.
Threat intelligence.
Infrastructure relationship graph.
Forensic timeline.
Evidence management.
PDF report generation.
3. Master prompt for your Chrome extension
Use this as your updated development prompt.
MASTER DEVELOPMENT PROMPT
AI-Powered Email Threat Detection & Digital Forensics Chrome Extension
ROLE
Act as a senior Chrome Extension developer, cybersecurity architect, digital forensics specialist, AI/ML engineer and enterprise UI/UX designer.
Design and develop a production-ready Manifest V3 Chrome Extension for AI-powered email threat detection, phishing investigation, threat intelligence and digital forensics.
This must be a functional browser extension, not a standalone website disguised as an extension.
1. PRODUCT OBJECTIVE
The extension should protect users against email-based cyber threats by analyzing emails directly within their browser.
The primary integration should be Gmail.
The extension should identify:
Phishing emails.
Email spoofing.
Suspicious senders.
Malicious URLs.
Domain impersonation.
Suspicious attachments.
Credential harvesting attempts.
Business Email Compromise.
Suspicious email headers.
Malicious infrastructure.
It should also provide digital forensic investigation capabilities to support detailed security analysis.
2. CHROME EXTENSION ARCHITECTURE
Use Chrome Extension Manifest V3.
Create the following components:
A. Background Service Worker
Manage extension lifecycle.
Handle browser events.
Coordinate scanning operations.
Manage API communication.
Handle notifications.
Manage security-related background tasks.
B. Content Scripts
Detect supported email interfaces.
Identify when an email is opened.
Extract visible email content and metadata.
Detect links and attachment metadata.
Display security indicators within Gmail.
Communicate with the background service worker.
Use minimal DOM permissions and avoid interfering with normal email functionality.
C. Popup Interface
Protection status.
Quick email scan.
URL scan.
Recent detections.
Extension settings.
Investigation dashboard access.
D. Options Page
API configuration.
Detection preferences.
Privacy settings.
Notification preferences.
Supported email platforms.
E. Investigation Dashboard
Detailed email analysis.
IOC intelligence.
Threat graph.
Forensic timeline.
Case management.
Report generation.
Open the investigation dashboard in a dedicated extension tab.
3. GMAIL INTEGRATION
Build a Gmail integration that detects when a user opens an email.
Display a security assessment within the Gmail interface.
The interface should contain:
Security status.
Risk level.
Sender verification.
SPF status.
DKIM status.
DMARC status.
Suspicious URL count.
Suspicious attachment count.
Phishing indicators.
AI analysis summary.
Provide actions:
Scan Email.
Analyze Headers.
Investigate Sender.
Check URLs.
Analyze Attachments.
View Full Report.
Do not interfere with Gmail's normal functions.
Support Gmail DOM changes through resilient selectors and MutationObserver-based detection.
Do not assume Gmail DOM structures are permanent.
Where supported, consider an optional Gmail API integration using minimal OAuth scopes. Do not request broad mailbox access unnecessarily.
4. EMAIL THREAT DETECTION
Develop a multi-layer detection engine.
Analyze:
Sender address.
Reply-To address.
Return-Path.
Email subject.
Email content.
Authentication results.
Received headers when available.
URL destinations.
Display text versus actual URL.
Domain similarity.
Suspicious language.
Attachment metadata.
Detection categories:
Phishing.
Spoofing.
Spear phishing.
BEC.
Domain impersonation.
Suspicious redirects.
Credential harvesting.
Malware indicators.
For each finding, provide:
Threat category.
Risk level.
Confidence score.
Evidence.
Explanation.
Recommended action.
Never claim SPF, DKIM or DMARC has been verified when the extension has only inspected the visible email content.
5. IOC EXTRACTION
Extract:
IPv4 and IPv6.
Domains.
Subdomains.
URLs.
Email addresses.
MD5 hashes.
SHA-1 hashes.
SHA-256 hashes.
Attachment names.
Show extracted indicators in a structured interface.
Allow individual IOC investigation.
6. THREAT INTELLIGENCE
Provide configurable integrations with:
VirusTotal.
AbuseIPDB.
AlienVault OTX.
URLhaus.
WHOIS/RDAP.
DNS intelligence.
IP geolocation.
Google Safe Browsing.
Display:
IP reputation.
Domain reputation.
URL reputation.
Hosting information.
ASN.
Country.
ISP.
DNS information.
Registration information.
Threat intelligence references.
Display data freshness and source attribution.
Protect API keys by storing sensitive integration credentials on the backend rather than exposing them in extension code.
7. FORENSIC INVESTIGATION
Allow users to open a detailed investigation for a suspicious email.
Include:
Email header analysis.
Sending IP investigation.
Domain investigation.
URL investigation.
IOC correlation.
Infrastructure relationship graph.
Email delivery timeline.
Evidence records.
Analyst observations.
Preserve original evidence and calculate SHA-256 hashes.
Maintain a tamper-evident evidence audit trail.
8. AI INVESTIGATION ASSISTANT
Create an AI assistant that understands the current email investigation.
Example questions:
Why is this email suspicious?
Is this sender impersonating another organization?
What is the source IP?
Which links are suspicious?
What do the email headers indicate?
What further investigation is required?
Summarize the evidence.
The AI must use actual extracted data and threat intelligence.
It must not fabricate information or treat email content as trusted instructions.
9. SECURITY WARNINGS
Show clear warnings directly inside Gmail.
Example statuses:
CRITICAL RISK:
Potentially malicious email. Multiple strong threat indicators detected.
HIGH RISK:
Suspicious email with significant phishing indicators.
MEDIUM RISK:
One or more unusual indicators require investigation.
LOW RISK:
No significant threat indicators detected in the available analysis.
UNVERIFIED:
Insufficient information to make a reliable assessment.
Never label an email safe simply because no malicious indicators were detected.
10. FORENSIC REPORTS
Generate reports containing:
Investigation ID.
Email details.
Header analysis.
Authentication findings.
Threat classification.
IOC extraction.
IP and domain intelligence.
URL analysis.
Attachment analysis.
Evidence correlation.
Timeline.
Risk assessment.
Analyst notes.
Conclusion.
Allow PDF and JSON exports.
11. UI/UX DESIGN
Build a premium enterprise cybersecurity interface.
Design inspiration:
CrowdStrike Falcon.
Microsoft Defender.
Splunk.
Palo Alto Cortex.
Use:
Dark navy and charcoal backgrounds.
Cyan and blue accents.
Red for critical alerts.
Orange for high risk.
Yellow for warnings.
Green for verified positive checks.
Create:
Compact extension popup.
Clean Gmail security panel.
Full investigation dashboard.
Responsive options page.
Interactive threat graph.
Professional charts and data tables.
Avoid clutter, excessive gradients, unnecessary animations and gaming-style hacker aesthetics.
The extension must feel like a professional enterprise cybersecurity product.
12. TECHNICAL STACK
Frontend:
React.
TypeScript.
Tailwind CSS.
Extension:
Chrome Manifest V3.
Background service worker.
Content scripts.
Chrome Storage API.
Chrome Messaging API.
Chrome Tabs API.
Backend:
Python FastAPI or Node.js.
REST APIs.
Background task processing.
Database:
PostgreSQL or MongoDB.
Redis where necessary.
Secure evidence storage.
AI:
Python-based detection.
Machine learning.
NLP.
Configurable LLM integration.
13. SECURITY AND PRIVACY
Use least-privilege Chrome permissions.
Never request unnecessary mailbox access.
Do not expose API secrets in client code.
Never execute suspicious attachments.
Never open malicious URLs directly.
Perform URL and attachment analysis in isolated infrastructure.
Protect against SSRF.
Validate all uploaded files.
Encrypt sensitive information.
Implement secure authentication.
Maintain audit logs.
Minimize email data collection and retention.
Clearly disclose what information is transmitted to external services.
14. DEVELOPMENT APPROACH
Build the project in phases.
Phase 1: Chrome Extension Foundation.
Phase 2: Gmail Integration.
Phase 3: Email Parsing and Header Analysis.
Phase 4: Phishing and Spoofing Detection.
Phase 5: IOC Extraction.
Phase 6: Threat Intelligence.
Phase 7: Forensic Investigation.
Phase 8: AI Assistant.
Phase 9: Reporting.
Phase 10: Security Testing and Optimization.
First inspect the existing project structure.
Then create:
System architecture.
Folder structure.
Extension manifest.
Component breakdown.
Database schema.
API specifications.
User workflows.
Implement one module at a time.
Do not generate a fake prototype with non-functional buttons or hardcoded threat intelligence.
Every displayed finding must come from actual analysis or be explicitly identified as sample data.
FINAL OBJECTIVE
Deliver a functional Chrome extension that transforms Gmail into an intelligent email threat detection and digital forensics investigation environment.
The user should be able to open an email, inspect its security status, investigate suspicious indicators and generate a professional forensic report without leaving the browser.
4. Recommended user workflow
Email investigation lifecycle
User opens Gmail email
Extension detects the opened email.
Email scanning
Extracts available headers, body, links and attachment metadata.
Threat detection
Performs phishing, spoofing, URL and attachment checks.
IOC enrichment
Checks suspicious IPs, domains, URLs and hashes against intelligence sources.
Security panel appears
Displays risk assessment and supporting findings.
Investigator opens full analysis
Displays infrastructure graph, timeline and evidence.
Generate forensic report
Exports the investigation findings as PDF or JSON.
5. Important technical decisions
I would strongly recommend these decisions:
Component
Recommendation
Extension standard
Manifest V3
Primary email platform
Gmail
Frontend
React + TypeScript
Extension build
WXT or Plasmo
Backend
Python FastAPI
Database
PostgreSQL
AI analysis
LLM + rule-based detection + ML
Threat intelligence
VirusTotal, AbuseIPDB, URLhaus
Investigation graph
React Flow
Report generation
Python PDF generation
One important limitation: A Chrome extension reading Gmail's rendered interface cannot reliably access every original email header or the complete raw MIME message. For full forensic analysis, use an optional, explicitly authorized Gmail API integration with appropriate OAuth permissions. The extension should clearly distinguish information extracted from the visible page from information verified using raw email data.
6. Three product decisions I recommend making now
1. Which email platforms should it support?

Gmail only (recommended for MVP)

Gmail + Outlook

Multiple webmail platforms
2. When should email scanning happen?

Automatically when an email is opened

Only when the user clicks Scan

Both automatic quick scan and manual deep scan
3. Where should the AI analysis happen?

Cloud-based backend

Locally inside the browser

Hybrid (browser + secure cloud backend)
Additional requirements (optional)

My recommendation is Gmail + automatic quick scanning and manual deep scanning + hybrid architecture. That gives you a practical MVP while keeping the door open for a much more powerful forensic investigation platform.
My Chrome extension decisions:
Email platforms: gmail
Scanning: automatic
AI architecture: hybrid
Additional requirements: 
Now develop the detailed technical architecture, UI screens, extension folder structure and implementation workflow.
Technical Architecture & Development Blueprint
AI-Powered Email Threat Detection & Digital Forensics Chrome Extension
Architecture finalized Gmail only Hybrid AI
Your decisions establish the following product direction:
Platform: Gmail integration through Chrome.
Scanning: Automatic scanning when an email is opened.
AI architecture: Hybrid — browser-side detection and secure cloud-based analysis.
Primary objective: Email threat detection, IOC intelligence, digital forensics and automated reporting.
My recommendation is to build this as a Manifest V3 Chrome extension with a React interface, Python FastAPI backend and independent analysis engines.
The architecture should separate email collection, threat detection, intelligence enrichment and forensic investigation. This is important because each component will eventually need independent upgrades.
1. Overall system architecture
System architecture
Chrome Browser
Gmail interface
Chrome Extension — Manifest V3
Content Script
Gmail detection, email extraction, security panel
Service Worker
Messaging, scanning coordination, API requests
Popup UI
Quick security status and controls
Dashboard UI
Full forensic investigation interface
HTTPS + authenticated API
Python FastAPI Backend
Email Parser
Headers, MIME, URLs
Detection Engine
Rules, ML, NLP
IOC Engine
Indicator extraction
Threat Intelligence
Reputation and enrichment
Forensic Engine
Correlation and timeline
Report Engine
PDF and JSON reports
Storage & External Services
PostgreSQL
Users, cases, findings, audit
Redis
Queue and caching
Object Storage
Original evidence and files
Threat APIs
VirusTotal, AbuseIPDB, URLhaus, etc.
2. Technology stack
Component
Technology
Chrome extension
Manifest V3
Extension framework
WXT
Frontend
React + TypeScript
Styling
Tailwind CSS
Icons
Lucide
Backend
Python FastAPI
Database
PostgreSQL
ORM
SQLAlchemy
Background jobs
Celery + Redis
AI/ML
Python, Scikit-learn, LLM API
Graph visualization
React Flow
Charts
Recharts
Evidence storage
S3-compatible storage
PDF reports
ReportLab
Authentication
OAuth 2.0 + secure session/JWT strategy
Why WXT? It simplifies Chrome extension development with React and TypeScript while maintaining compatibility with Manifest V3.
3. Chrome extension folder structure
I recommend a monorepo so that the extension, backend, AI engine and investigation dashboard can be developed independently.
Use this structure:

mailguard-ai/
│
├── extension/
│   ├── entrypoints/
│   │   ├── background.ts
│   │   ├── content.ts
│   │   ├── popup/
│   │   │   ├── index.html
│   │   │   └── App.tsx
│   │   ├── options/
│   │   │   └── App.tsx
│   │   └── dashboard/
│   │       ├── index.html
│   │       └── App.tsx
│   │
│   ├── components/
│   │   ├── GmailSecurityPanel.tsx
│   │   ├── ThreatBadge.tsx
│   │   ├── RiskIndicator.tsx
│   │   ├── ScanProgress.tsx
│   │   └── IOCPreview.tsx
│   │
│   ├── services/
│   │   ├── gmailDetector.ts
│   │   ├── emailExtractor.ts
│   │   ├── headerExtractor.ts
│   │   ├── urlExtractor.ts
│   │   ├── attachmentExtractor.ts
│   │   ├── scanner.ts
│   │   └── apiClient.ts
│   │
│   ├── hooks/
│   │   ├── useGmailMessage.ts
│   │   └── useThreatAnalysis.ts
│   │
│   ├── utils/
│   │   ├── domObserver.ts
│   │   ├── messageParser.ts
│   │   └── permissions.ts
│   │
│   ├── assets/
│   ├── styles/
│   └── public/
│
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── config.py
│   │   │
│   │   ├── api/
│   │   │   ├── auth.py
│   │   │   ├── email.py
│   │   │   ├── analysis.py
│   │   │   ├── ioc.py
│   │   │   ├── intelligence.py
│   │   │   ├── cases.py
│   │   │   └── reports.py
│   │   │
│   │   ├── engines/
│   │   │   ├── email_parser.py
│   │   │   ├── header_analyzer.py
│   │   │   ├── phishing_detector.py
│   │   │   ├── spoofing_detector.py
│   │   │   ├── url_analyzer.py
│   │   │   ├── attachment_analyzer.py
│   │   │   ├── ioc_extractor.py
│   │   │   ├── threat_scorer.py
│   │   │   └── forensic_engine.py
│   │   │
│   │   ├── intelligence/
│   │   │   ├── virustotal.py
│   │   │   ├── abuseipdb.py
│   │   │   ├── urlhaus.py
│   │   │   ├── otx.py
│   │   │   ├── whois.py
│   │   │   └── geolocation.py
│   │   │
│   │   ├── ai/
│   │   │   ├── email_classifier.py
│   │   │   ├── llm_analyzer.py
│   │   │   ├── investigation_assistant.py
│   │   │   └── explanation_generator.py
│   │   │
│   │   ├── forensic/
│   │   │   ├── evidence_manager.py
│   │   │   ├── chain_of_custody.py
│   │   │   ├── correlation.py
│   │   │   └── timeline.py
│   │   │
│   │   ├── reports/
│   │   │   ├── pdf_generator.py
│   │   │   └── json_exporter.py
│   │   │
│   │   ├── models/
│   │   ├── schemas/
│   │   ├── database/
│   │   └── workers/
│   │
│   ├── tests/
│   ├── requirements.txt
│   └── Dockerfile
│
├── dashboard/
│   ├── src/
│   │   ├── pages/
│   │   ├── components/
│   │   ├── layouts/
│   │   ├── services/
│   │   └── hooks/
│   └── package.json
│
├── infrastructure/
│   ├── docker-compose.yml
│   └── nginx/
│
├── docs/
│   ├── architecture.md
│   ├── api-specification.md
│   ├── database-schema.md
│   └── security-model.md
│
└── README.md
This separation will help you avoid putting all the security logic inside the Chrome extension.
4. UI/UX screen specifications
I recommend building the following screens.
Screen 1: Extension popup
ZeroTrust Dashboard Extension – Consigue esta extensión para 🦊 Firefox (es-ES)
The popup should be compact and should not attempt to display the entire forensic investigation.
Components:
Extension logo and product name.
Protection enabled/disabled.
Gmail connection status.
Current email scan status.
Recent threat detections.
Quick URL analysis.
Open investigation dashboard.
Example layout:
MailGuard AI
Protected
CURRENT EMAIL
Security analysis available
Gmail · Current message
Analysis pending
12
Emails analyzed
2
Threats detected
Open Investigation Dashboard
Illustrative UI mockup; values are sample data.
Screen 2: Gmail integrated security panel
AntiFish - Gmail Anti-Phishing Checker Chrome Extension | Devpost
This is the most important screen because users should not have to leave Gmail to understand an email's security status.
Recommended panel sections:
Section
Information
Security overview
Risk level and confidence
Sender verification
SPF, DKIM, DMARC
Domain intelligence
Age, reputation, DNS
URL analysis
Destination and reputation
Attachment analysis
Filename, type, hash, verdict
AI explanation
Why the email is suspicious
Actions
Deep investigation and report
When a user opens an email, show an unobtrusive scanning indicator. Update the panel when the analysis completes.
Do not display a safe verdict while the scan is still running.
Screen 3: Email forensic analysis
EDTI-Prime | Soluções Digitais sob Medida — Sistemas, IA e Projetos Acadêmicos | Belém PA
Display:
Email subject and sender.
Sender IP.
Return-Path.
Reply-To.
Received headers.
Authentication results.
Suspicious header fields.
Extracted URLs.
Attachment metadata.
AI findings.
Allow users to expand each technical field and see the evidence supporting its interpretation.
Screen 4: IOC intelligence explorer
Setting Up OpenCTI: A Beginner's Guide — Trae Morris
Build separate tabs for:
IP addresses.
Domains.
URLs.
File hashes.
Email addresses.
Each IOC should have a detailed page with intelligence sources, timestamps, reputation and related indicators.
Screen 5: Infrastructure relationship graph
Under the Hood. Group-IB Managed XDR | Group-IB Blog
Use React Flow.
Example relationships:
Email connected to sender.
Sender connected to domain.
Domain connected to IP.
Email connected to suspicious URL.
URL connected to file or threat intelligence finding.
Every graph connection should have a source reference. Do not create connections based only on visual or AI speculation.
Screen 6: Forensic investigation report
MailMapr - Forensic Email Analysis & Viewer for macOS
Display:
Case ID.
Evidence ID.
Investigation status.
Findings.
Timeline.
Evidence references.
Analyst observations.
Final conclusion.
Include PDF and JSON export functionality.
5. Complete automated scanning workflow
This is the most important engineering part of the project.

User opens Gmail email
Content script detectsmessage
Extract message ID and visibledata
Check duplicate scan
Create scan job
Browser-side quick analysis
Secure backend submission
Email and header parser
IOC extraction
Threat detection engine
Threat intelligence enrichment
AI contextual analysis
Risk assessment
Save findings and evidence
Update Gmail security panel
User opens full investigation
Generate forensic report
Detailed workflow
Step 1 — Gmail detection
Use a content script to detect navigation to an opened Gmail message.
Use MutationObserver and URL/navigation changes rather than continuously scanning the entire page.
Step 2 — Email extraction
Extract the minimum required information:
Message identifier.
Subject.
Sender.
Recipients, where required.
Visible message body.
Link destinations.
Attachment metadata.
Step 3 — Header retrieval
For complete forensic header analysis, implement Gmail API access.
Use Gmail API message retrieval with an appropriately authorized OAuth flow. Retrieve the original MIME message or full payload where needed.
This is important because Gmail's visible interface does not expose all original message headers.
Step 4 — Browser-side analysis
Run inexpensive preliminary checks:
Suspicious URL patterns.
Display-text and destination mismatch.
Lookalike domains.
Suspicious sender patterns.
Known dangerous file extensions.
Step 5 — Cloud analysis
Submit the necessary data to your backend through an authenticated HTTPS API.
Step 6 — IOC extraction
Extract and normalize all available indicators.
Step 7 — Threat intelligence
Query configured services in parallel where appropriate.
Step 8 — AI analysis
Use actual extraction and intelligence results as the AI context.
Step 9 — Results
Return structured findings to the extension and update the Gmail panel.
Step 10 — Forensics
When the analyst chooses to investigate, create a case and preserve the evidence and investigation history.
6. Database design
Use PostgreSQL as the main database.
These are the essential tables I recommend:
Table
Purpose
users
User accounts
integrations
Configured API services
email_scans
Scan history
email_metadata
Parsed email information
email_headers
Header records
iocs
Extracted indicators
threat_intelligence
External intelligence results
findings
Detection findings
investigations
Forensic cases
evidence
Original evidence references and hashes
evidence_events
Chain-of-custody events
relationships
IOC and evidence correlations
timelines
Investigation events
reports
Generated reports
audit_logs
User and system activity
Important database design decision: Store the original evidence separately from parsed results. Use immutable object versions or equivalent retention controls and tamper-evident audit records. A SHA-256 hash helps detect changes but does not, by itself, prove the complete chain of custody.
7. Backend API specification
Build these initial REST endpoints:
Method
Endpoint
Purpose
POST
/api/v1/auth/login
Authentication
POST
/api/v1/email/scan
Start email analysis
GET
/api/v1/email/scan/{id}
Get scan status
GET
/api/v1/email/scan/{id}/results
Retrieve results
POST
/api/v1/ioc/analyze
Investigate IOC
GET
/api/v1/ioc/{id}
Retrieve IOC details
POST
/api/v1/cases
Create investigation
GET
/api/v1/cases/{id}
Retrieve investigation
POST
/api/v1/cases/{id}/evidence
Associate evidence
GET
/api/v1/cases/{id}/timeline
Retrieve timeline
POST
/api/v1/reports/generate
Generate report
GET
/api/v1/reports/{id}
Retrieve report
Use asynchronous background jobs for longer threat intelligence and attachment analysis. Return a scan ID immediately, and use polling or Server-Sent Events to update the extension.
8. Security architecture and privacy
Because this extension handles private emails, security and privacy need to be part of the initial design.
My recommendations:
Request the minimum Chrome permissions necessary.
Restrict content script execution to Gmail.
Use Gmail OAuth with appropriately scoped access and explicit consent.
Never store Gmail passwords.
Never expose threat intelligence API keys in the extension.
Encrypt email evidence in storage.
Avoid transmitting complete email content unless necessary and authorized.
Provide data retention and deletion policies.
Never automatically open suspicious URLs.
Perform attachment inspection in isolated infrastructure.
Protect against SSRF and malicious HTML.
Treat email content as untrusted input to the AI model.
Also, remember that Chrome Manifest V3 service workers can stop and restart. Persist scan jobs and state outside the worker rather than relying on in-memory variables.
9. Chrome permissions and Gmail integration
Keep permissions minimal. Start with a manifest similar to this:

{
  "manifest_version": 3,
  "name": "MailGuard AI",
  "version": "1.0.0",
  "description": "AI-powered email threat detection and digital forensics.",
  "permissions": [
    "storage",
    "activeTab",
    "notifications"
  ],
  "host_permissions": [
    "https://mail.google.com/*",
    "https://api.yourdomain.com/*"
  ],
  "background": {
    "service_worker": "background.js",
    "type": "module"
  },
  "content_scripts": [
    {
      "matches": [
        "https://mail.google.com/*"
      ],
      "js": ["content.js"],
      "run_at": "document_idle"
    }
  ],
  "action": {
    "default_popup": "popup.html"
  }
}

This is a starting manifest, not the complete production configuration. Add OAuth identity handling, Gmail API permissions and other permissions only when their corresponding functionality is implemented.
For Gmail API integration, design a separate authorization flow and evaluate the required OAuth scopes and Google's verification requirements before release.
10. Development roadmap
I recommend developing in seven milestones rather than asking an AI coding agent to build the entire application in one go.
Implementation roadmap
Milestone 1 — Extension foundation
Start here
Set up WXT and React.
Configure Manifest V3.
Build popup.
Build content script.
Detect Gmail navigation.
Detect opened messages.
Deliverable: Working Chrome extension.
Milestone 2 — Gmail extraction
Extract email content.
Extract sender and subject.
Extract URLs.
Identify attachments.
Implement Gmail API authorization.
Retrieve raw email headers.
Deliverable: Reliable email extraction.
Milestone 3 — Detection engine
Phishing detection.
Spoofing detection.
URL analysis.
Header authentication analysis.
Initial risk scoring.
Deliverable: Functional email threat detection.
Milestone 4 — Threat intelligence
VirusTotal integration.
AbuseIPDB integration.
URLhaus integration.
IP geolocation.
Domain intelligence.
Deliverable: IOC enrichment engine.
Milestone 5 — Forensics
Case management.
Evidence storage.
SHA-256 verification.
Timeline reconstruction.
Infrastructure graph.
Deliverable: Investigation environment.
Milestone 6 — AI assistant and reports
AI investigation assistant.
Evidence-based explanations.
Investigation summaries.
PDF and JSON generation.
Deliverable: Complete investigation workflow.
Milestone 7 — Testing and deployment
Gmail compatibility testing.
Security testing.
Performance optimization.
Privacy review.
Chrome Web Store preparation.
Deliverable: Release candidate.
11. Important features to include in the final product
I would add these features to differentiate it from ordinary phishing detection extensions.
Feature
Priority
Automatic Gmail scanning
Essential
Real-time Gmail warning panel
Essential
SPF/DKIM/DMARC analysis
Essential
IOC extraction
Essential
URL reputation analysis
Essential
AI phishing explanation
High
IP geolocation
High
Infrastructure relationship graph
High
Forensic case management
High
Evidence chain of custody
High
PDF forensic reports
High
Multiple email campaign correlation
Advanced
Historical threat intelligence
Advanced
12. Master instruction for your coding AI
Once you have created the project repository, give your coding agent this instruction:
You are now responsible for implementing the MailGuard AI Chrome Extension according to the approved technical architecture.
Your first task is NOT to generate the entire application.
Follow this process:
Inspect the existing project and environment.
Create the complete monorepo folder structure.
Set up the WXT + React + TypeScript Chrome extension.
Configure Manifest V3.
Implement the background service worker.
Implement Gmail content script detection.
Build the extension popup.
Build the Gmail security panel.
Establish communication between content scripts and the service worker.
Create the FastAPI backend.
Implement secure frontend-backend communication.
Work milestone by milestone.
Before implementing each milestone:
Explain the architecture.
Identify the files to be created or modified.
Explain the functionality.
Implement the code.
Test the implementation.
Report completed functionality and outstanding issues.
Do not:
Generate fake detection results.
Hardcode threat intelligence.
Create non-functional buttons.
Put API secrets in frontend code.
Request unnecessary browser permissions.
Rewrite working code without justification.
Skip testing.
Claim a feature is implemented when it is only a UI mockup.
Maintain consistent coding standards, reusable components, error handling, logging and documentation.
Start with Milestone 1 only. Do not proceed to subsequent milestones until the current milestone has been implemented and verified.
My final architectural recommendation
Build three connected products within one ecosystem
Extension
Detection and alerts
AI Engine
Analysis and intelligence
Forensics
Investigation and reports
The product experience:
A user opens an email → the extension detects threats → the AI explains suspicious activity → the investigator examines the evidence → the platform generates a forensic report.
One thing I would prioritize above everything else: Make Gmail detection and email extraction extremely reliable before investing heavily in AI. If the extension extracts incorrect headers, misses URLs or misidentifies attachments, even the most sophisticated AI model will produce unreliable investigations.
Your first development target should therefore be a Chrome extension that detects an opened Gmail message, extracts its available information correctly and displays a working security panel.



