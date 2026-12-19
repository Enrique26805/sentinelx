import { expect, test } from "@playwright/test";

test.describe("anomalies, intel and knowledge", () => {
  test("looks up a CVE and searches the knowledge base", async ({ page }) => {
    await page.goto("/threats");
    await expect(page.getByRole("heading", { name: /Anomalies \(\d+ of \d+/ })).toBeVisible();

    await page.getByLabel("Type").selectOption("cve");
    await page.getByLabel("Indicator").fill("CVE-2021-44228");
    await page.getByRole("button", { name: "Look up" }).click();
    await expect(page.getByText("Known exploited")).toBeVisible();

    await page.getByLabel("Ask the knowledge base").fill("password spraying false positives");
    await page.getByRole("button", { name: "Search" }).click();
    await expect(page.getByText(/not evidence/).first()).toBeVisible();
    await expect(page.locator("ol li").first()).toBeVisible();
  });
});
