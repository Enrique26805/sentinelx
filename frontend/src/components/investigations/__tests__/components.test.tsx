import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { MOCK_INVESTIGATIONS } from "@/lib/api/mock/investigations";
import { EvidenceList } from "../EvidenceList";
import { mergeById } from "../LiveProgress";
import { ReportView } from "../ReportView";
import { StepList } from "../StepList";

const done = MOCK_INVESTIGATIONS.find((i) => i.status === "completed" && i.verdict === "malicious")!;

describe("investigation components", () => {
  it("StepList shows each tool call with its server, tool and arguments", () => {
    const call = done.steps.find((s) => s.kind === "tool_call" && Object.keys(s.arguments).length)!;
    render(<StepList steps={[call]} />);
    expect(screen.getByText(`${call.server}.${call.tool}`)).toBeInTheDocument();
    expect(screen.getByText(call.message)).toBeInTheDocument();
  });

  it("EvidenceList groups evidence by how it is known", () => {
    render(<EvidenceList evidence={done.evidence} />);
    const observed = screen.getByRole("region", { name: "observed evidence" });
    const count = done.evidence.filter((e) => e.confidence === "observed").length;
    expect(within(observed).getAllByRole("listitem")).toHaveLength(count);
  });

  it("ReportView keeps facts and hypotheses apart and lists actions needing approval", () => {
    render(<ReportView investigation={done} />);
    expect(screen.getByText("Facts (from evidence)")).toBeInTheDocument();
    expect(screen.getByText("Hypotheses (need checking)")).toBeInTheDocument();
    expect(screen.getAllByText("Needs approval")).toHaveLength(done.report!.proposed_actions!.length);
    expect(screen.getByText("malicious")).toBeInTheDocument();
  });

  it("mergeById ignores an item the stream sends twice", () => {
    const list = [{ id: 1 }, { id: 2 }];
    expect(mergeById(list, { id: 2 })).toBe(list);
    expect(mergeById(list, { id: 3 })).toHaveLength(3);
  });
});
