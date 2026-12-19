import { expect, test } from "@playwright/test";

test.describe("approvals", () => {
  test("an admin approves a pending action with a note", async ({ page }) => {
    await page.goto("/approvals");
    const card = page.locator("article").first();
    await expect(card).toBeVisible();
    const id = (await card.getByTestId("approval-id").innerText()).trim();

    await card.getByRole("textbox").fill("Approved in the end-to-end test.");
    await card.getByRole("button", { name: "Approve" }).click();
    await expect(page.locator("article", { hasText: id })).toHaveCount(0);

    await page.getByRole("tab", { name: /Approved/ }).click();
    const decided = page.locator("article", { hasText: id });
    await expect(decided).toContainText("Approved by demo-admin");
    await expect(decided).toContainText("Approved in the end-to-end test.");
  });

  test("rejecting needs a reason", async ({ page }) => {
    await page.goto("/approvals");
    const card = page.locator("article").first();
    await card.getByRole("button", { name: "Reject" }).click();
    await expect(card.getByRole("alert")).toContainText("Say why");
  });
});
