import { expect, test } from "@playwright/test";

test.describe("incidents", () => {
  test("an incident shows its timeline and accepts a note", async ({ page }) => {
    await page.goto("/incidents");
    await page.getByRole("link", { name: /jsmith account taken over/ }).click();
    await expect(page).toHaveURL(/\/incidents\/2001$/);
    await expect(page.getByRole("heading", { name: "Timeline" })).toBeVisible();
    await expect(page.getByText("Case file INC-0001")).toBeVisible();

    const note = `E2E note ${Date.now()}`;
    await page.getByLabel("Note").fill(note);
    await page.getByRole("button", { name: "Add note" }).click();
    await expect(page.getByText(note)).toBeVisible();
  });

  test("a status change is recorded in the timeline", async ({ page }) => {
    await page.goto("/incidents/2003");
    await page.getByLabel("Status").selectOption("investigating");
    await page.getByRole("button", { name: "Update" }).first().click();
    await expect(page.getByText(/Status changed from \w+ to investigating/).first()).toBeVisible();
  });
});
