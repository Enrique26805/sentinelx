import { expect, test } from "@playwright/test";

test.describe("overview and navigation", () => {
  test("the overview shows headline numbers and links to the queue", async ({ page }) => {
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
    await expect(page.getByRole("link", { name: /^Open alerts/ })).toBeVisible();
    await expect(page.getByText("Demo data")).toBeVisible();
    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Alert queue" }).click();
    await expect(page).toHaveURL(/\/alerts$/);
    await expect(page.getByRole("heading", { name: "Alert queue" })).toBeVisible();
  });

  test("every screen in the sidebar opens without an error", async ({ page }) => {
    await page.goto("/");
    const links = page.getByRole("navigation", { name: "Main" }).getByRole("link");
    const hrefs = await links.evaluateAll((els) => els.map((e) => e.getAttribute("href")!));
    expect(hrefs.length).toBeGreaterThanOrEqual(8);
    for (const href of hrefs) {
      await page.goto(href);
      await expect(page.locator("main")).toBeVisible();
      await expect(page.getByText("This page could not load its data")).toHaveCount(0);
    }
  });
});
