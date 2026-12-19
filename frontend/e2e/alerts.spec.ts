import { expect, test } from "@playwright/test";

test.describe("alert queue", () => {
  test("filters by severity through the URL", async ({ page }) => {
    await page.goto("/alerts");
    await page.getByRole("button", { name: "critical", exact: true }).click();
    await expect(page).toHaveURL(/severity=critical/);
    const rows = page.locator("tbody tr");
    await expect(rows.first()).toBeVisible();
    const count = await rows.count();
    for (let i = 0; i < count; i++) await expect(rows.nth(i)).toContainText("critical");
  });

  test("searches after typing and opens an alert's details", async ({ page }) => {
    await page.goto("/alerts");
    await page.getByRole("searchbox", { name: "Search alerts" }).fill("WS-004");
    await expect(page).toHaveURL(/q=WS-004/);
    await expect(page.locator("tbody tr")).toHaveCount(3);
    await page.locator("tbody tr").first().getByRole("link").first().click();
    const panel = page.getByRole("complementary", { name: /Alert ALR-/ });
    await expect(panel).toBeVisible();
    await expect(panel.getByText("WS-004").first()).toBeVisible();
  });
});
