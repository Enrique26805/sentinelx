import { expect, test } from "@playwright/test";

test.describe("investigations", () => {
  test("starting an investigation streams progress live, then shows the report", async ({ page }) => {
    await page.goto("/investigations/new");
    await page.getByLabel("Target IP").fill("203.0.113.150");
    await page.getByLabel("Target user").fill("mlopez");
    await page.getByRole("button", { name: "Start investigation" }).click();

    await expect(page).toHaveURL(/\/investigations\/\d+$/);
    // Steps arrive one by one over Server-Sent Events...
    await expect(page.getByText(/Investigation trace \([1-9]\d* steps\)/)).toBeVisible({ timeout: 20_000 });
    // ...and when the run ends the page refreshes with the report.
    await expect(page.getByText("Risk score")).toBeVisible({ timeout: 45_000 });
    await expect(page.getByRole("heading", { name: "Facts (from evidence)" })).toBeVisible();
  });

  test("the form refuses an invalid IP address", async ({ page }) => {
    await page.goto("/investigations/new");
    await page.getByLabel("Target IP").fill("999.1.1.1");
    await page.getByRole("button", { name: "Start investigation" }).click();
    // (Next.js has its own role="alert" route announcer, so match the text.)
    await expect(page.getByText(/not a valid IP address/)).toBeVisible();
  });

  test("an agent report shows its grounded narrative and reference knowledge", async ({ page }) => {
    await page.goto("/investigations/5");
    await expect(page.getByText(/sentences backed by evidence/)).toBeVisible();
    await expect(page.getByRole("heading", { name: /Reference knowledge/ })).toBeVisible();
  });
});
