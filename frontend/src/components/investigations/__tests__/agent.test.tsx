import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { MOCK_INVESTIGATIONS } from "@/lib/api/mock/investigations";
import { AgentPanel } from "../AgentPanel";
import { ReportView } from "../ReportView";

const agentRun = MOCK_INVESTIGATIONS.find((i) => i.report?.agent)!;

describe("agent investigation", () => {
  it("AgentPanel shows the narrative, its grounding and the planner", () => {
    render(<AgentPanel agent={agentRun.report!.agent!} />);
    expect(screen.getByText(/sentences backed by evidence/)).toBeInTheDocument();
    expect(screen.getByText(/Planner: heuristic/)).toBeInTheDocument();
    expect(screen.getAllByText("E001").length).toBeGreaterThan(0);
  });

  it("the report keeps reference knowledge apart from evidence", () => {
    render(<ReportView investigation={agentRun} />);
    expect(screen.getByText(/Reference knowledge/)).toBeInTheDocument();
    expect(screen.getByText(/it is not evidence that it happened here/)).toBeInTheDocument();
  });
});
