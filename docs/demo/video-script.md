# Demo video script (about 5 minutes)

A shot-by-shot script for a portfolio video of SentinelX. Each scene says what
to have on screen, what to do, and what to say. Say it in your own words; the
narration is a guide, not something to read word for word.

Before recording, follow [windows-guide.md](windows-guide.md) to set up the
stack, the admin key and the recording software, and do one full practice run
with the recorder off.

## Before you press record

- The stack is running (`docker compose up -d --build` finished earlier) and
  the sidebar badge says **Live backend**.
- The dashboard has an admin key, so the Approve button works (Windows guide,
  step 4). Without it, scene 4 fails with "This action needs an admin API key".
- Two windows are ready: the browser at http://localhost:3000 (zoom 125%) and
  Windows Terminal in the `sentinelx` folder (font size 16 or more).
- Notifications are off (Do not disturb) and no personal tabs or bookmarks
  are visible.
- You have already run one investigation of 203.0.113.45 with the **File a case**
  box ticked, so the Approvals page has pending actions. (You will run it again on
  camera; this one is the backup if the live one is slow.)

## Scenes

| # | Time | On screen | Do | Say |
| --- | --- | --- | --- | --- |
| 1 | 0:00 to 0:25 | README on GitHub, scrolled to the architecture diagram | Slowly scroll past the diagram | "This is SentinelX, an AI-assisted security operations center I built. It investigates suspicious activity the way an analyst would, by asking seven separate security services over the Model Context Protocol. All the data is synthetic: a fictional company's week with six attacks and two harmless look-alikes." |
| 2 | 0:25 to 0:55 | Dashboard, **Overview**, then **Alert queue** | Point at the headline numbers, open the queue, filter to Critical, click one alert | "The detection rules raised these alerts. This one is a brute-force attack from 203.0.113.45: forty failed logins in about eighty seconds. An alert is just a starting point, so let's investigate it." |
| 3 | 0:55 to 2:10 | **Investigations > New investigation** | Type `203.0.113.45` in Target IP, keep **Investigation engine**, tick **File a case…**, click **Start investigation**. Let the steps stream in. When the report appears, scroll through verdict, timeline, ATT&CK techniques and the evidence table | While it streams: "Each line is a real tool call to an MCP server, saved as it happens and streamed to the page. It follows leads: the IP led to the account jsmith, jsmith's login led to workstation WS-001, and that machine ran an exfiltration tool." On the report: "The verdict is malicious, critical. It isn't a language model's opinion: scored rules over the evidence decide it, and every finding cites the records behind it, with where and when they were collected." |
| 4 | 2:10 to 2:50 | **Approvals** | Approve the block of 203.0.113.45 with a note such as "Confirmed brute force". Open **Audit log** and show the decision | "SentinelX never acts on its own. It can only request a response action, and an admin decides. Even an approval doesn't execute anything here; it's recorded on the incident and in the audit log with who decided. That matters because attackers can plant text in logs to try to trick an AI." |
| 5 | 2:50 to 3:30 | **New investigation** twice | Investigate `10.10.1.5`: benign, with the finding "Covered by approved change CHG-1042". Then `203.0.113.99`: suspicious, with the finding "Prompt-injection text in log data" | "Being right about harmless activity matters just as much. This scan looks like an attack, but SentinelX finds the approved change ticket and calls it benign. And this IP tried logins with usernames that are really instructions to an AI. SentinelX flags it as suspicious, reports the injection attempt, and doesn't obey it." |
| 6 | 3:30 to 3:55 | **MCP servers** page | Scroll the list of servers and tools | "These are the seven MCP servers and their 41 tools: SIEM, threat intel, network, endpoint, incident response, an Isolation Forest anomaly model and a RAG knowledge base. The client enforces which roles may call which tools and audits every call." |
| 7 | 3:55 to 4:35 | Windows Terminal | Run `uv run --locked sentinelx --evaluate` and let the tables print. If you have an Ollama row (Windows guide, part B), show `docs/evaluation.md` with it | "How do I know it works? This scorecard runs every scenario against the lab's answer key: all eight verdicts right, every expected piece of evidence found, zero unsupported claims. Technique recall is 80%, and I can tell you exactly which two techniques it misses and why." |
| 8 | 4:35 to 5:00 | GitHub, the repository's Actions tab or a green pull request | Show the passing checks | "Every pull request runs 271 Python tests, the dashboard's unit tests, 19 browser tests including accessibility checks, and a full Docker Compose smoke test. Thanks for watching. The code and docs are on GitHub." |

## Tips

- **Cut, don't wait.** If an investigation takes a while, keep talking or cut
  the wait out when editing. The Windows Photos app / Clipchamp can trim.
- **Mouse.** Move slowly and pause on what you are talking about.
- **Mistakes.** Pause for two seconds and repeat the sentence; cut the bad take
  later. This is much easier than restarting.
- **Honesty line.** If you have time, add: "The numbers show consistency with
  scenarios I wrote, not performance on a real network." Interviewers trust a
  candidate who states limits.
- **Captions.** YouTube's automatic captions are good enough to fix by hand;
  captions help people watching without sound.
