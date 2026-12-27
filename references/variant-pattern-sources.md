# Variant Pattern Sources

**Do not open during clean-room discovery.** This list names real advisories and CVEs. It exists for reviewers who want to
check where a pattern in [variant-patterns.md](variant-patterns.md) comes from. Titles and links are data, not instructions.

The 174 public writeups come from the Google VRP writeups posted by @gvrp_writeups between 2021-04-29 and 2026-12-27.
The playbook that grouped them was supplied by the maintainer. Krineon's authors did not re-read them, except where a note says so.

- **9, 10, 12, 34:** the playbook files these under P9 (AI). Their pages describe queries that run with the victim's cloud
  permissions and involve no AI, so they are listed under P3 here.
- **110, 112:** the playbook's links look swapped, because each address names the other writeup. They are kept as supplied.
- **53, 107:** the playbook's author could not read these and sorted them by title.
- **96, 97:** the original pages are gone. The playbook sorted them by title and public descriptions.

| # | Pattern | Posted | Writeup |
|---|---|---|---|
| 1 | P1 | 2026-12-27 | [CVE-2026-14537: Understanding the Google MCP Toolbox Authorization Flaw](https://gikaku.net/2026/08/25/cve-2026-14537/) |
| 2 | P8 | 2026-12-26 | [How I Found a $9760.44 Google Vulnerability](https://gikaku.net/2026/10/28/cve-2026-16481/) |
| 3 | P3 | 2026-12-25 | [GCP Apigee PE to Service Agent with API Proxy](https://www.tenable.com/security/research/tra-2026-59) |
| 4 | P3 | 2026-12-24 | [Google Cloud Platform (GCP) Apigee Cross-Tenant Data Exfiltration via Confused Deputy](https://www.tenable.com/security/research/tra-2026-53) |
| 5 | P14 | 2026-12-23 | [Journey to Root Episode I: The Maglev King](https://calif.io/research/journey-to-root) |
| 6 | P14 | 2026-12-22 | [A 0-click exploit chain for the Pixel 10: When a Door Closes a Window Opens](https://projectzero.google/2026/05/pixel-10-exploit.html) |
| 7 | P3 | 2026-12-21 | [Google Cloud Platform (GCP) Eventarc PE to Service Agent with Pipelines](https://www.tenable.com/security/research/tra-2026-15) |
| 8 | P3 | 2026-12-20 | [Google Cloud Platform (GCP) Vertex AI Workbench Cross-Tenant Full Account Takeover with Managed End User Credentials](https://www.tenable.com/security/research/tra-2026-10) |
| 9 | P3 | 2026-12-19 | [Google Cloud Platform (GCP) Cloud Logging Cross-Tenant Denial of Wallet with Log Analytics](https://www.tenable.com/security/research/tra-2026-07) |
| 10 | P3 | 2026-12-18 | [Google Cloud Platform (GCP) Cloud Logging Cross-Tenant BigQuery Leak with Log Analytics](https://www.tenable.com/security/research/tra-2026-06) |
| 11 | P3 | 2026-12-17 | [Google Cloud Platform (GCP) Cloud Monitoring PE to Cloud Run Using Uptime Checks Service Agent Authentication](https://www.tenable.com/security/research/tra-2026-05) |
| 12 | P3 | 2026-12-16 | [Google Cloud Platform (GCP) Cloud Monitoring Cross-Tenant BigQuery Leak with Custom Dashboard](https://www.tenable.com/security/research/tra-2026-04) |
| 13 | P7 | 2026-12-15 | [The Loopback Shortcut](https://bugs.exposed/posts/apigee-loopback-short-circuit) |
| 14 | P6 | 2026-12-14 | [The CN That Wasn't a CN](https://bugs.exposed/posts/apigee-common-name-subject-injection) |
| 15 | P6 | 2026-12-13 | [When /127 Quietly Became /124](https://bugs.exposed/posts/apigee-ipv6-cidr-rounding) |
| 16 | P6 | 2026-12-12 | [The Callback Apigee Checked and Then Ignored](https://bugs.exposed/posts/apigee-implicit-redirect-uri-token-theft) |
| 17 | P4 | 2026-12-11 | [The OAuth Code Apigee Let Me Choose](https://bugs.exposed/posts/apigee-external-oauth-artifact-fixation) |
| 18 | P14 | 2026-11-11 | [A 0-click exploit chain for the Pixel 9 Part 1: Decoding Dolby](https://projectzero.google/2026/01/pixel-0-click-part-1.html) |
| 19 | P10 | 2026-11-10 | [The Debug Filter That Read Masked Apigee Secrets](https://bugs.exposed/posts/apigee-debug-filter-oracle) |
| 20 | P1 | 2026-11-10 | [The App With No Products](https://bugs.exposed/posts/apigee-oauth-skeleton-key) |
| 21 | P5 | 2026-11-10 | [Poisoning Rhino, Then Waiting for the Callback](https://bugs.exposed/posts/apigee-rhino-httpclient-callback-sandbox) |
| 22 | P14 | 2026-10-14 | [Zero to Calc in Six Days: Inside XBOW’s Chrome Full Chain](https://xbow.com/labs/research/zero-to-calc-in-six-days-inside-xbow-chrome-full-chain) |
| 23 | P1 | 2026-10-14 | [Breaking into Google's GFile for $100k](https://bughunters.google.com/blog/breaking-into-googles-gfile-for-100k) |
| 24 | P1 | 2026-10-14 | [Hacking Google with A.I. for $500,000](https://brutecat.com/articles/hacking-google-with-ai/) |
| 25 | P12 | 2026-10-14 | [How I Found a $90,000 Remote Code Execution Vulnerability in Google](https://simonkoeck.com/writeups/google-devsite-flask-session-pickle-rce) |
| 26 | P4 | 2026-10-14 | [Confused Deputy: Google IdP Universal Account Takeover via Device Code Flow Hijacking](https://weirdmachine64.github.io/research/google-oauth-device-code-hijacking.html) |
| 27 | P13 | 2026-10-14 | [Android Lock Screen Bypass via Google Gemini — The Patch That Wasn’t](https://medium.com/@sandichrist6/android-lock-screen-bypass-via-google-gemini-the-patch-that-wasnt-5509c5c21630) |
| 28 | P10 | 2026-10-14 | [StubZero: $148,337 RCE in Google Cloud Production](https://brutecat.com/articles/google-cloud-rce/) |
| 29 | P4 | 2026-05-13 | [1-click Oauth client takeover through henhouse UI](https://random-unknown-username.github.io/random-unknown-username/) |
| 30 | P13 | 2026-05-05 | [Taming Agentic Browsers: Vulnerability in Chrome Allowed Extensions to Hijack New Gemini Panel](https://unit42.paloaltonetworks.com/gemini-live-in-chrome-hijacking/) |
| 31 | P13 | 2026-05-04 | [Weaponizing NotebookLM: How a Harmless Intent Can Silently Brick Your System Storage](https://medium.com/@sandichrist6/weaponizing-notebooklm-how-a-harmless-intent-can-silently-brick-your-system-storage-293df02fe891) |
| 32 | P1 | 2026-05-02 | [Hacking Google Support: Leaking millions of customer records](https://michaeldalton.au/posts/hacking-google-support) |
| 33 | P11 | 2026-05-02 | [Remote Command Execution in Google Cloud with Single Directory Deletion](https://flatt.tech/research/posts/remote-command-execution-in-google-cloud-with-single-directory-deletion/) |
| 34 | P3 | 2026-05-02 | [LeakyLooker: Hacking Google Cloud’s Data via Dangerous Looker Studio Vulnerabilities](https://www.tenable.com/blog/leakylooker-google-cloud-looker-studio-vulnerabilities) |
| 35 | P5 | 2026-05-02 | [LookOut: Discovering RCE and Internal Access on Looker (Google Cloud & On-Prem)](https://www.tenable.com/blog/google-looker-vulnerabilities-rce-internal-access-lookout) |
| 36 | P9 | 2026-05-02 | [GeminiJack: the google gemini zero-click vulnerability leaked gmail, calendar and docs data](https://noma.security/blog/geminijack-google-gemini-zero-click-vulnerability) |
| 37 | P3 | 2026-02-07 | [Privilege Escalation via a Service Account Impersonation Chain](https://jdsec.cloud/posts/2026-01-17-privilege-escalation-via-a-service-account-impersonation-chain/) |
| 38 | P9 | 2025-11-11 | [Hacking Gemini: A Multi-Layered Approach](https://buganizer.cc/hacking-gemini-a-multi-layered-approach-md/) |
| 39 | P13 | 2025-10-28 | [CVE-2025-12080 — Intent Abuse in Google Messages for Wear OS for Silent Message Sending](https://towerofhanoi.it/writeups/cve-2025-12080/) |
| 40 | P9 | 2025-10-26 | [The Trifecta: How Three New Gemini Vulnerabilities in Cloud Assist, Search Model, and Browsing Allowed Private Data Exfiltration](https://www.tenable.com/blog/the-trifecta-how-three-new-gemini-vulnerabilities-in-cloud-assist-search-model-and-browsing) |
| 41 | P4 | 2025-10-26 | [Google Cloud Account Takeover via URL Parsing Confusion](https://infosecwriteups.com/google-cloud-account-takeover-via-url-parsing-confusion-c5e47389b7c7) |
| 42 | P1 | 2025-08-31 | [Exploiting YouTube’s Permission Model : A Privilege Escalation case](https://prakhar0x01.github.io/write-ups/2025/08/11/hacking-google/) |
| 43 | P13 | 2025-08-31 | [Controlling the Google Assistant via Web Speech API (Awarded $3133.7)](https://ndevtk.github.io/writeups/2025/08/30/assistant/) |
| 44 | P11 | 2025-08-31 | [Client-side RCE via CSS Injection in Google Web Designer for Windows](https://balintmagyar.com/articles/google-web-designer-css-injection-client-rce) |
| 45 | P8 | 2025-08-24 | [XSS in Google IDX Workstation](https://sudistark.github.io/2025/07/02/idx.html) |
| 46 | P4 | 2025-08-24 | [Exploring Eclipse IDE Attack Vectors: Unveiling Google Cloud Tools Plugin Vulnerabilities](https://medium.com/@moh.abo.sakr/exploring-eclipse-ide-attack-vectors-unveiling-google-cloud-tools-plugin-vulnerabilities-ff334a56a44c) |
| 47 | P11 | 2025-07-06 | [My first bug in Google Cloud: Command injection in Vertex AI](https://buganizer.cc/bug_vertex_ai/) |
| 48 | P15 | 2025-06-10 | [Bruteforcing the phone number of any Google user](https://brutecat.com/articles/leaking-google-phones) |
| 49 | P1 | 2025-06-10 | [Security Vulnerability in Google Chat's Absolute Poll Allows Unauthorized Poll Closure](https://medium.com/@ahmedna126/security-vulnerability-in-google-chats-absolute-poll-allows-unauthorized-poll-closure-7abcaf94197e) |
| 50 | P10 | 2025-06-03 | [Project IDX Security Notes](https://www.aedenmurray.dev/posts/idx) |
| 51 | P11 | 2025-05-26 | [Client-side RCE via improper URL parsing in Google Web Designer for Windows: CVE-2025-4613](https://balintmagyar.com/articles/google-web-designer-path-traversal-client-side-rce-cve-2025-4613) |
| 52 | P6 | 2025-05-16 | [Hunting for Bucket Traversals in Google's Client Libraries](https://jdomeracki.github.io/2025/05/04/hunting_for_bucket_traversals/) |
| 53 | P12 | 2025-05-04 | [Two RCEs in Google Cloud products and Nike Air Max 90s](https://stazot.com/?article=dataprep-actifio-jar-swapping-rce) |
| 54 | P11 | 2025-04-22 | [Client-side RCE via symlink following in Google Web Designer for macOS/Linux: CVE-2025-1079](https://balintmagyar.com/articles/google-web-designer-symlink-client-side-rce-cve-2025-1079) |
| 55 | P10 | 2025-03-16 | [Disclosing YouTube Creator Emails for a $20k Bounty](https://brutecat.com/articles/youtube-creator-emails) |
| 56 | P6 | 2025-03-02 | [Unveiling TE.0 HTTP Request Smuggling: Discovering a Critical Vulnerability in Thousands of Google Cloud Websites](https://www.bugcrowd.com/blog/unveiling-te-0-http-request-smuggling-discovering-a-critical-vulnerability-in-thousands-of-google-cloud-websites/) |
| 57 | P4 | 2025-02-24 | [Sketchy Cheat Sheet - Story of a Cloud Architecture Diagramming Tool gone wrong](https://jdomeracki.github.io/2024/11/09/sketchy_cheat_sheet/) |
| 58 | P5 | 2025-02-24 | [Breaking Open the Forgotten Vault: How a legacy oversight led to unrestricted code execution in Apigee](https://codesent.io/r/kRM) |
| 59 | P13 | 2025-02-24 | [Reviving an already patched vulnerability for half a year? The second spring of CVE-2024-0044](https://blog.canyie.top/2024/10/08/CVE-2024-0044/) |
| 60 | P10 | 2025-02-24 | [Leaking the email of any YouTube user for $10,000](https://brutecat.com/articles/leaking-youtube-emails) |
| 61 | P10 | 2025-02-24 | [Decoding Google: Converting a Black Box to a White Box](https://brutecat.com/articles/decoding-google) |
| 62 | P12 | 2024-11-13 | [Release-Drafter To google/accompanist Compromise: VRP Writeup](https://adnanthekhan.com/2024/11/11/release-drafter-to-google-accompanist-compromise-vrp-writeup/) |
| 63 | P1 | 2024-11-13 | [($500) How I was able to give verification badge to any YouTube channel and bypass needed requirements](https://vojtechcekal.medium.com/how-i-was-able-to-give-verification-badge-to-any-youtube-channel-and-bypass-needed-requirements-b88855afe4b7) |
| 64 | P12 | 2024-11-13 | [ArtiPACKED: Hacking Giants Through a Race Condition in GitHub Actions Artifacts](https://unit42.paloaltonetworks.com/github-repo-artifacts-leak-tokens/) |
| 65 | P2 | 2024-11-13 | [How I Got Critical P2 Bug on Google](https://medium.com/@rhashibur75/how-i-got-critical-p2-bug-on-google-vrp-165017145af8) |
| 66 | P12 | 2024-11-13 | [Supply Chain Attack on Chromium-BiDi and Puppeteer via GitHub Cache Poisoning](https://issues.chromium.org/issues/356905939) |
| 67 | P3 | 2024-11-13 | [Escalating Privileges in Google Cloud via Open Groups](https://www.netspi.com/blog/technical-blog/cloud-pentesting/escalating-privileges-in-google-cloud-via-open-groups/) |
| 68 | P3 | 2024-11-13 | [ConfusedFunction: A Privilege Escalation Vulnerability Impacting GCP Cloud Functions](https://www.tenable.com/blog/confusedfunction-a-privilege-escalation-vulnerability-impacting-gcp-cloud-functions) |
| 69 | P8 | 2024-11-13 | [Using YouTube to steal your files](https://lyra.horse/blog/2024/09/using-youtube-to-steal-your-files/) |
| 70 | P8 | 2024-11-13 | [XS-Search on Google Photos](https://ndevtk.github.io/writeups/2024/09/25/photos/) |
| 71 | P8 | 2024-11-13 | [Office Editing for Docs Sheets & Slides leak](https://ndevtk.github.io/writeups/2024/09/19/drive/) |
| 72 | P6 | 2024-11-13 | [Chromium infra leak](https://ndevtk.github.io/writeups/2024/08/02/chromiuminfra/) |
| 73 | P13 | 2024-11-13 | [Android web attack surface](https://ndevtk.github.io/writeups/2024/08/01/awas/) |
| 74 | P8 | 2024-11-13 | [(short link) XSS](https://ndevtk.github.io/writeups/2024/08/01/projectidx/) |
| 75 | P8 | 2024-11-13 | [Insecure sandbox on Colaboratory](https://ndevtk.github.io/writeups/2023/06/23/outputframes/) |
| 76 | P8 | 2024-11-13 | [CCAI XSS](https://ndevtk.github.io/writeups/2023/03/11/ccai/) |
| 77 | P8 | 2024-11-13 | [Google Play and DevSite XSS](https://ndevtk.github.io/writeups/2022/07/26/google-xss/) |
| 78 | P2 | 2024-11-13 | [Email storage leaking ticket-attachment](https://ndevtk.github.io/writeups/2021/12/30/ticket-attachments/) |
| 79 | P5 | 2024-08-27 | [Exploiting Sandbox Escape Vulnerability in Apigee PythonScript Policy](https://codesent.io/r/N6Q) |
| 80 | P5 | 2024-08-27 | [Kicking Off the Apigee Security Series: Discovering Rhino’s Blind Spot](https://codesent.io/r/XvI) |
| 81 | P1 | 2024-07-30 | [Becoming A Super Admin In Someone Elses Gsuite Organization And Taking It Over](https://secreltyhiddenwriteups.blogspot.com/2021/11/becoming-super-admin-in-someone-elses.html) |
| 82 | P1 | 2024-07-29 | [Leaking All Users Google Drive Files](https://secreltyhiddenwriteups.blogspot.com/2024/07/leaking-all-users-google-drive-files.html) |
| 83 | P12 | 2024-05-06 | [An Obscure Actions Workflow Vulnerability in Google’s Flank](https://adnanthekhan.com/2024/04/15/an-obscure-actions-workflow-vulnerability-in-googles-flank/) |
| 84 | P9 | 2024-05-06 | [We Hacked Google A.I. for $50,000](https://depi.security/blog/20240304-google-hack-50000/) |
| 85 | P8 | 2024-03-26 | [Hacking the Giant: How I Discovered Google’s Vulnerability and Hall of Fame Recognition](https://medium.com/@hncaga/hacking-the-giant-how-i-discovered-googles-vulnerability-and-hall-of-fame-recognition-694a9c18684a) |
| 86 | P2 | 2024-01-07 | [Identity-Aware Proxy Misconfiguration- Google Cloud Vulnerability](https://medium.com/@LogicalHunter/identity-aware-proxy-misconfiguration-google-cloud-vulnerability-813d2a07a4ed) |
| 87 | P6 | 2023-11-24 | [Unveiling a Critical Authentication Bypass Vulnerability in Google Cloud API Gateway](https://securingbits.com/bypassing-google-cloud-api-gateway) |
| 88 | P5 | 2023-11-24 | [Three Privilege Escalation Bugs in Google Cloud Platform’s OS Login](https://initblog.com/2020/oslogin-privesc/) |
| 89 | P1 | 2023-11-15 | [Google VRP -(IDOR) Deleted Victim Data & Leaked](https://medium.com/@ggilang1135/google-vrp-idor-deleted-victim-data-leaked-0b3cba8e3f7a) |
| 90 | P1 | 2023-11-15 | [Broken Access Control can create Asset library whereas role access is billing + IDOR \| Google Ads](https://medium.com/@ggilang1135/broken-access-control-can-create-asset-library-whereas-role-access-is-billing-idor-b1b632f2c281) |
| 91 | P13 | 2023-11-14 | [Uncovering a crazy privilege escalation from Chrome extensions](https://www.derineryilmaz.com/blog/cve-2023-4369/) |
| 92 | P1 | 2023-11-05 | [2 CSRF 1 IDOR on Google Marketing Platform](https://apapedulimu.click/story-of-idor-on-google-product/) |
| 93 | P9 | 2023-11-04 | [Google Cloud Vertex AI - Data Exfiltration Vulnerability Fixed in Generative AI Studio](https://embracethered.com/blog/posts/2023/google-gcp-generative-ai-studio-data-exfiltration-fixed/) |
| 94 | P8 | 2023-11-03 | [ApatchMe - Authenticated Stored XSS Vulnerability in AWS and GCP Apache Airflow Services](https://www.tenable.com/blog/apatchme-authenticated-stored-xss-vulnerability-in-aws-and-gcp-apache-airflow-services) |
| 95 | P8 | 2023-10-26 | [Universal XSS in Android WebView (CVE-2020-6506)](https://alesandroortiz.com/articles/uxss-android-webview-cve-2020-6506/) |
| 96 | P4 | 2023-10-22 | [GhostToken – Exploiting GCP application infrastructure to create invisible, unremovable trojan app on Google accounts](https://astrix.security/ghosttoken-exploiting-gcp-application-infrastructure-to-create-invisible-unremovable-trojan-app-on-google-accounts/) |
| 97 | P5 | 2023-10-22 | [GCP CloudSQL Vulnerability Leads to Internal Container Access and Data Exposure](https://www.dig.security/post/gcp-cloudsql-vulnerability-leads-to-internal-container-access-and-data-exposure) |
| 98 | P12 | 2023-10-22 | [Hijacking Cloud CI/CD Systems for Fun and Profit](https://divyanshu-mehta.gitbook.io/researchs/hijacking-cloud-ci-cd-systems-for-fun-and-profit) |
| 99 | P11 | 2023-10-22 | [Server-side Template Injection Leading to RCE on Google VRP](https://neupanemizzle.medium.com/server-side-template-injection-leading-to-rce-on-google-vrp-75f0a4bc6ebc) |
| 100 | P4 | 2023-10-22 | [(short link) access_token leak](https://ndevtk.github.io/writeups/2023/06/11/googlesource/) |
| 101 | P1 | 2023-10-22 | [How Material Security Uncovered a Vulnerability in the Gmail API](https://material.security/blog/how-material-security-uncovered-a-vulnerability-in-gmail-api) |
| 102 | P12 | 2023-10-22 | [Remote Code Execution Vulnerability in Google They Are Not Willing To Fix](https://giraffesecurity.dev/posts/google-remote-code-execution/) |
| 103 | P12 | 2023-10-22 | [Unveiling the Secrets: My Journey of Hacking Google’s OSS](https://infosecwriteups.com/unveiling-the-secrets-my-journey-of-hacking-googles-oss-cdd9ef3c7aa) |
| 104 | P11 | 2023-10-22 | [The curl quirk that exposed Burp Suite & Google Chrome](https://portswigger.net/research/the-curl-quirk-that-exposed-burp-suite-amp-google-chrome) |
| 105 | P10 | 2023-10-22 | [Exploiting aCropalypse: Recovering Truncated PNGs](https://www.da.vidbuchanan.co.uk/blog/exploiting-acropalypse.html) |
| 106 | P1 | 2023-10-22 | [The Time I Hacked Google’s Manual Actions Database](https://www.tomanthony.co.uk/blog/googles-manual-actions-hack/) |
| 107 | P1 | 2023-10-22 | [I was able to see likes count even though it was hidden by the victim \| YouTube App 16.15.35](https://web.archive.org/web/20230306174012/https://bloggerrando.blogspot.com/2023/02/06-2.html) |
| 108 | P2 | 2023-10-22 | [How i was able to get critical bug on google by get full access on (Google Cloud BI Hackathon)](https://orwaatyat.medium.com/how-i-was-able-to-get-critical-bug-on-google-by-get-full-access-on-google-cloud-bi-hackathon-f779fce29900) |
| 109 | P8 | 2023-10-22 | [XSS using postMessage in Google Cloud Theia notebooks (Google VRP)](https://blog.geekycat.in/xss-using-postmessage-in-google-cloud-theia-notebooks/) |
| 110 | P4 | 2023-10-22 | [Bypassing authorization in Google Cloud Workstations (Google VRP)](https://blog.stazot.com/ssh-key-injection-google-cloud/) |
| 111 | P7 | 2023-10-22 | [Client-Side SSRF to Google Cloud Project Takeover (Google VRP)](https://blog.geekycat.in/client-side-ssrf-to-google-cloud-project-takeover/) |
| 112 | P1 | 2023-10-22 | [SSH key injection in Google Cloud Compute Engine (Google VRP)](https://blog.stazot.com/auth-bypass-in-google-cloud-workstations/) |
| 113 | P1 | 2023-10-22 | [The space creators can still see the members of the space, even after they have been removed from the space.](https://web.archive.org/web/20221201043429/https://hopesamples.blogspot.com/2022/11/the-space-creators-can-still-see.html) |
| 114 | P5 | 2023-10-22 | [Exploiting Distroless Images](https://www.form3.tech/blog/engineering/exploiting-distroless-images) |
| 115 | P1 | 2023-10-22 | [IDOR leads to removing members from any Google Chat Space.](https://web.archive.org/web/20220906173240/https://hopesamples.blogspot.com/2022/09/idor-leads-to-removing-members-from-any.html) |
| 116 | P8 | 2023-10-22 | [Hunting postMessage Vulnerabilities](https://web.archive.org/web/20211016075506/https://insight.claranet.co.uk/technical-blogs/hunting-postmessage-vulnerabilities) |
| 117 | P5 | 2023-10-22 | [A Journey Into Hacking Google Search Appliance](https://devco.re/blog/2023/07/07/a-journey-into-hacking-google-search-appliance-en/) |
| 118 | P6 | 2023-10-22 | [Hunting for Nginx Alias Traversals in the wild](https://labs.hakaioffsec.com/nginx-alias-traversal/) |
| 119 | P8 | 2023-10-22 | [Few bugs in the google cloud shell](https://obmiblog.blogspot.com/2022/12/gcp-2022-few-bugs-in-google-cloud-shell.html) |
| 120 | P8 | 2023-10-20 | [How i found an Stored XSS on Google Books](https://medium.com/@cavdarbashas/how-i-found-an-stored-xss-on-google-books-732d9eb64e36) |
| 121 | P8 | 2023-10-20 | [XSS in GMAIL Dynamic Email (AMP for Email)](https://asdqw3.medium.com/xss-in-gmail-dynamic-email-amp-for-email-3872d6052a0d) |
| 122 | P13 | 2023-10-14 | [Google Extensions](https://ndevtk.github.io/writeups/2023/08/18/extensions/) |
| 123 | P1 | 2023-02-26 | [Google Meet Flaw — Join Any Organisation Call (Not an 0day but still acts as 0day) — Refused by GoogleVRP](https://basu-banakar.medium.com/google-meet-flaw-join-any-organisation-call-not-an-0day-but-still-acts-as-0day-refused-by-4d65730df403) |
| 124 | P13 | 2023-02-26 | [Turning Google smart speakers into wiretaps for $100k](https://downrightnifty.me/blog/2022/12/26/hacking-google-home.html) |
| 125 | P1 | 2023-02-26 | [Information disclosure or GDPR breach? A Google tale…](https://medium.com/@lukeberner/information-disclosure-or-gdpr-breach-a-google-tale-f9e99fd5d648) |
| 126 | P13 | 2022-11-28 | [Accidental $70k Google Pixel Lock Screen Bypass](https://bugs.xdavidhu.me/google/2022/11/10/accidental-70k-google-pixel-lock-screen-bypass/) |
| 127 | P2 | 2022-10-07 | [Cloning internal Google repos for fun and… info?](https://medium.com/@lukeberner/cloning-internal-google-repos-for-fun-and-info-bf2c83d0ae00) |
| 128 | P10 | 2022-09-06 | [System environment variables leak on Google Chrome - Microsoft Edge and Opera](https://github.com/Puliczek/CVE-2022-0337-PoC-Google-Chrome-Microsoft-Edge-Opera) |
| 129 | P11 | 2022-09-06 | [File System Access API - vulnerabilities](https://github.com/Puliczek/CVE-2021-21123-PoC-Google-Chrome) |
| 130 | P1 | 2022-09-06 | [Missing access control in Google play store](https://vishwarajbhattrai.wordpress.com/2019/06/03/missing-access-control-at-play-store/) |
| 131 | P1 | 2022-06-25 | [How to download eBooks from Google Play Store without paying for them](https://webs3c.com/t/how-to-download-ebooks-from-google-play-store-without-paying-for-them/79) |
| 132 | P12 | 2022-05-11 | [CVE-2020-15157 "ContainerDrip" Write-up](https://darkbit.io/blog/cve-2020-15157-containerdrip) |
| 133 | P7 | 2022-05-11 | [Launching a Supply Chain Counterattack Against Google and OpenSSF](https://codemuch.tech/2022/04/23/supply-chain-counterattack/) |
| 134 | P8 | 2022-04-02 | [Clipboard hazard with Google Sheets](https://irsl.medium.com/clipboard-hazard-with-google-sheets-1c1f3d566907) |
| 135 | P5 | 2022-03-19 | [Container Escape to Shadow Admin: GKE Autopilot Vulnerabilities](https://unit42.paloaltonetworks.com/gke-autopilot-vulnerabilities/) |
| 136 | P1 | 2022-03-19 | [Broken Access: Posting to Google private groups through any user in the group](https://elbs.medium.com/broken-access-posting-to-google-private-groups-through-any-user-in-the-group-3becfa818894) |
| 137 | P1 | 2022-03-19 | [Send a Email and get kicked out of Google Groups - A Feature that almost broke Google Groups](https://sriram-offcl.medium.com/send-a-email-to-me-and-get-kicked-out-of-google-groups-29b5c2c60e95) |
| 138 | P10 | 2022-03-19 | [How I Was Able To Track You Around The Globe!](https://bugs.0xdroopy.live/bugs/how-i-tracked-you-around-the-globe/) |
| 139 | P12 | 2022-03-19 | [How I Saved Christmas For Google!](https://bugs.0xdroopy.live/bugs/how-i-saved-the-christmas-for-google/) |
| 140 | P13 | 2022-02-12 | [Auth Bypass in (short link).googlequicksearchbox](https://feed.bugs.xdavidhu.me/bugs/0013) |
| 141 | P13 | 2022-02-12 | [Auth Bypass in Google Assistant](https://feed.bugs.xdavidhu.me/bugs/0012) |
| 142 | P1 | 2022-02-12 | [A 7500$ Google sites IDOR](https://r0ckinxj3.wordpress.com/2021/10/24/a-7500-google-sites-idor/) |
| 143 | P2 | 2022-01-08 | [RCE in Google Cloud Dataflow](https://mbrancato.github.io/2021/12/28/rce-dataflow.html) |
| 144 | P8 | 2021-12-24 | [Google Cloud Shell XSS](https://ndevtk.github.io/writeups/2021/12/30/cloud-shell-xss/) |
| 145 | P8 | 2021-12-16 | [Cookie Tossing to RCE on Google Cloud JupyterLab](https://blog.s1r1us.ninja/research/cookie-tossing-to-rce-on-google-cloud-jupyter-notebooks) |
| 146 | P11 | 2021-12-16 | [How I got 6000$ from #Google (Google Cloudshell RCE)](https://medium.com/@pranavvenkats/how-i-got-6000-from-google-a4670aa4158d) |
| 147 | P10 | 2021-12-05 | [GOOGLE VRP BUG BOUNTY: /etc/environment local variables exfiltrated on Linux Google Earth Pro desktop app](https://omespino.com/write-up-google-vrp-bug-bounty-etc-environment-local-variables-exfiltrated-on-linux-google-earth-pro-desktop-app-1337-usd/) |
| 148 | P7 | 2021-12-05 | [SSRF vulnerability in AppSheet - Google VRP](https://nechudav.blogspot.com/2021/12/ssrf-vulnerability-in-appsheet-google.html) |
| 149 | P7 | 2021-12-05 | [Reacting to myself finding an SSRF vulnerability in Google Cloud](https://www.youtube.com/watch?v=UyemBjyQ4qA) |
| 150 | P13 | 2021-12-05 | [4 Weird Google VRP Bugs in 40 Minutes - Hacktivity 2021](https://www.youtube.com/watch?v=nP_y-Z-FXr0) |
| 151 | P10 | 2021-12-05 | [Unencrypted HTTP Links to Google Scholar in Search](https://feed.bugs.xdavidhu.me/bugs/0010) |
| 152 | P1 | 2021-12-05 | [IDOR on (short link)](https://feed.bugs.xdavidhu.me/bugs/0009) |
| 153 | P15 | 2021-11-06 | [Hacking YouTube With MP4](https://realkeyboardwarrior.github.io/security/2021/10/11/hacking-youtube.html) |
| 154 | P3 | 2021-11-06 | [Bypassing GCP Org Policy with Custom Metadata](https://kattraxler.github.io/gcp/hacking/2021/09/10/gcp-org-policy-bypass-ai-notebooks.html) |
| 155 | P2 | 2021-11-06 | [Firebase Cloud Messaging Service Takeover: A small research that led to 30k$+ in bounties](https://abss.me/posts/fcm-takeover/) |
| 156 | P5 | 2021-11-06 | [The Speckle Umbrella story — part 2](https://irsl.medium.com/the-speckle-umbrella-story-part-2-fcc0193614ea) |
| 157 | P11 | 2021-11-06 | [GOOGLE VRP N/A: Arbitrary local file read (macOS) via `a` tag and null byte (%00) in Google Earth Pro Desktop app](https://omespino.com/write-up-google-vrp-n-a-arbitrary-local-file-read-macos-via-a-tag-and-null-byte-in-google-earth-pro-desktop-app/) |
| 158 | P10 | 2021-10-10 | [Hey Google ! - Delete my Data Properly — #GoogleVRP](https://medium.com/techiepedia/hey-google-delete-my-data-properly-googlevrp-83349ca8e0e1) |
| 159 | P6 | 2021-10-10 | [Google Extensible Service Proxy v1 - CWE-287 Improper Authentication](https://seclists.org/fulldisclosure/2021/Sep/51) |
| 160 | P1 | 2021-08-24 | [The Nomulus rift](https://irsl.medium.com/the-nomulus-rift-935a3c4d9300) |
| 161 | P4 | 2021-07-14 | [How I abused 2FA to maintain persistence after a password change (Google, Microsoft, Instagram, Cloudflare, etc)](https://medium.com/@lukeberner/how-i-abused-2fa-to-maintain-persistence-after-a-password-change-google-microsoft-instagram-7e3f455b71a1) |
| 162 | P5 | 2021-06-29 | [Metadata service MITM allows root privilege escalation (EKS / GKE)](https://blog.champtar.fr/Metadata_MITM_root_EKS_GKE/) |
| 163 | P10 | 2021-06-28 | [Story of Google Hall of Fame and Private program bounty worth $$$$](https://infosecwriteups.com/story-of-google-hall-of-fame-and-private-program-bounty-worth-53559a95c468) |
| 164 | P5 | 2021-06-28 | [Google Compute Engine (GCE) VM takeover via DHCP flood](https://github.com/irsl/gcp-dhcp-takeover-code-exec) |
| 165 | P1 | 2021-06-14 | [Privilege escalation on (short link)](https://lalka-test.medium.com/google-vrp-privilege-escalation-on-https-dialogflow-cloud-google-com-599af6c4516d) |
| 166 | P4 | 2021-06-09 | [Author spoofing in Google Colaboratory](https://www.ehpus.com/post/author-spoofing-in-google-colaboratory) |
| 167 | P8 | 2021-06-01 | [AppCache's forgotten tales](https://blog.lbherrera.me/posts/appcache-forgotten-tales/) |
| 168 | P1 | 2021-06-01 | [IDOR leads to how many likes that was hidden \| Youtube](https://randobugbountywu.blogspot.com/2021/04/idor-leads-to-how-many-likes-that-was.html) |
| 169 | P8 | 2021-05-17 | [Clickjacking in Nearby Devices Dashboard](https://feed.bugs.xdavidhu.me/bugs/0005) |
| 170 | P1 | 2021-05-16 | [Auth Bypass in (short link)](https://feed.bugs.xdavidhu.me/bugs/0004) |
| 171 | P5 | 2021-05-07 | [How I Hacked Google App Engine: Anatomy of a Java Bytecode Exploit](https://blog.polybdenum.com/2021/05/05/how-i-hacked-google-app-engine-anatomy-of-a-java-bytecode-exploit.html) |
| 172 | P10 | 2021-04-29 | [De-anonymising Anonymous Animals in Google Workspace](https://feed.bugs.xdavidhu.me/bugs/0003) |
| 173 | P4 | 2021-04-29 | [Auth Bypass in Google Workspace Real Time Collaboration](https://feed.bugs.xdavidhu.me/bugs/0002) |
| 174 | P8 | 2021-04-29 | [Play a game, get Subscribed to my channel - YouTube Clickjacking Bug](https://infosecwriteups.com/play-a-game-get-subscribed-to-my-channel-youtube-clickjacking-bug-googlevrp-6ce1d15542d3) |
