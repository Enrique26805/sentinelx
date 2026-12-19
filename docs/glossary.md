# Glossary

Terms used across SentinelX, in plain words.

| Term | Meaning in SentinelX |
| --- | --- |
| **SOC** (Security Operations Center) | The team and tools that watch an organisation's systems, investigate alerts and respond to incidents. |
| **SIEM** (Security Information and Event Management) | A system that collects logs from many sources so they can be searched together. Here: the login logs server. |
| **EDR** (Endpoint Detection and Response) | Software on each computer that records process starts, file writes, account changes, and raises alerts. |
| **Flow record** | A one-line summary of a network connection: who, to whom, which port, how many bytes. |
| **IOC** (Indicator of Compromise) | A concrete value to search for: an IP, domain, file hash, username or hostname. |
| **Threat intelligence** | What the wider world knows about an indicator (here: fictional mock data). |
| **Alert** | Something a rule or tool flagged. It may be a false positive. |
| **Incident** | A confirmed or suspected security problem, managed as a case. |
| **Vulnerability / exploit / threat / risk** | A weakness / code or steps that use it / someone or something that might / the likelihood times the impact. |
| **False positive / false negative** | An alert on innocent activity / an attack nobody alerted on. |
| **Precision / recall** | Of the alerts, how many were real / of the real attacks, how many were caught. |
| **MITRE ATT&CK** | A public catalogue of attacker behaviour. Each technique has an ID (T1110.003 = Password Spraying) and a tactic (the attacker's goal). |
| **Brute force / password spraying** | Many passwords against one account / one password against many accounts. |
| **Beaconing** | Malware contacting its controller at a regular interval. |
| **Exfiltration** | Copying data out of the organisation. |
| **MCP** (Model Context Protocol) | An open protocol for giving AI applications tools, resources and prompts in a standard way. |
| **MCP host / client / server** | The application (SentinelX) / its connection to one server / a separate program offering capabilities. |
| **Tool / resource / prompt** | An action the host can invoke / read-only context / a reusable instruction template. |
| **JSON-RPC** | The request/response message format MCP uses. |
| **stdio transport** | Running a server as a child process and exchanging messages over its standard input and output. |
| **Agent** | A loop where a model chooses an action, observes the result and chooses again. |
| **LangGraph** | A library for writing agents as explicit graphs of nodes (steps) and edges (allowed transitions) over shared state. |
| **Interrupt / checkpointer** | Pausing a LangGraph run for a human and saving its state so it can resume exactly where it stopped. |
| **Prompt injection** | Text in data (a log, a page) that tries to give an AI instructions. |
| **Grounding / hallucination** | Tying each claim to evidence / a fluent claim with no support. |
| **RAG** (Retrieval-Augmented Generation) | Retrieving relevant documents to support an answer, with citations. |
| **Embedding / vector database** | A list of numbers representing text meaning / a database that finds the nearest ones (Qdrant). |
| **Hybrid search** | Combining keyword (sparse) and meaning (dense) search. |
| **Isolation Forest** | An unsupervised ML model that scores how easily a point can be isolated; unusual points isolate quickly. |
| **Anomaly** | Something unusual. Not necessarily malicious: an indicator that needs investigation. |
| **Provenance** | Where a piece of evidence came from: server, tool, record ID, time observed, time collected. |
| **RBAC** (Role-Based Access Control) | Permissions given to roles (viewer, analyst, admin) rather than to individuals. |
| **Least privilege** | Giving each component only the access it needs. |
| **SSE** (Server-Sent Events) | A one-way stream from server to browser over HTTP, used for live investigation progress. |
| **Docker image / container / volume** | A packaged file system and start command / a running copy / storage that survives containers. |
