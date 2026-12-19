/**
 * Mock knowledge search (RAG) and MCP server health.
 *
 * The passages were recorded from the backend's knowledge search for ten
 * typical analyst questions. The real search uses embeddings and hybrid
 * ranking; this mock scores passages by shared words, which is enough to try
 * the screen. Server health and the tool list are a recorded snapshot.
 */

import type { KnowledgePassage, KnowledgeSearch, McpServerHealth, McpTool } from "../types";
import knowledge from "./fixtures/knowledge.json";
import mcp from "./fixtures/mcp.json";

type StoredPassage = Omit<KnowledgePassage, "rank" | "score">;
const CORPUS = knowledge as { notice: string; passages: StoredPassage[] };

export const MOCK_MCP_SERVERS = (mcp as { servers: McpServerHealth[] }).servers;
export const MOCK_MCP_TOOLS = (mcp as { tools: McpTool[] }).tools;

const STOP = new Set(["the", "a", "an", "of", "to", "and", "or", "in", "on", "for", "is", "what", "how", "should", "i", "do"]);
const words = (text: string) =>
  text
    .toLowerCase()
    .split(/[^a-z0-9.]+/)
    .filter((w) => w.length > 1 && !STOP.has(w));

export function mockSearchKnowledge(query: string, limit = 8): KnowledgeSearch {
  const terms = [...new Set(words(query))];
  const scored = CORPUS.passages
    .map((p) => {
      const haystack = new Set(words(`${p.citation.title} ${p.citation.section ?? ""} ${p.text} ${(p.techniques ?? []).join(" ")}`));
      const hits = terms.filter((t) => haystack.has(t)).length;
      return { p, score: terms.length ? hits / terms.length : 0 };
    })
    .filter((x) => x.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, limit);
  return {
    query,
    notice: CORPUS.notice,
    count: scored.length,
    results: scored.map(({ p, score }, i) => ({ ...p, rank: i + 1, score: Math.round(score * 1000) / 1000 })),
  };
}
