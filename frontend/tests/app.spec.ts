import { test, expect, Page } from "@playwright/test";
async function access(page: Page, name: string) {
  await page.goto("/login");
  await page.getByRole("button", { name, exact: true }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
}
test("analyst investigation through PDF export", async ({ page }) => {
  page.on("pageerror", (e) => console.log(e.message));
  page.on("dialog", (d) => d.accept());
  page.on("response", (r) => {
    if (r.status() >= 400) console.log(r.status(), r.url());
  });
  await access(page, "Analyst");
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  const dialog = page.locator("dialog");
  const submit = async () => {
    await dialog.locator("footer .primary").click();
    await expect(dialog).toHaveCount(0);
  };
  const search = page.getByLabel("Global IOC search");
  await search.fill("192.0.2.42");
  await search.press("Enter");
  await page
    .getByRole("link", { name: "192.0.2.42", exact: true })
    .first()
    .click();
  await button("Re-enrich IOC").click();
  await expect(page.getByText("Risk assessment")).toBeVisible();
  await expect(
    page.getByText("Enriched ·", { exact: false }).first(),
  ).toBeVisible();
  await page.getByPlaceholder("New tag").fill("investigation");
  await button("Add tag").click();
  await expect(page.getByText("investigation ×")).toBeVisible();
  await page.getByPlaceholder("Add a note…").fill("Analyst note");
  await button("Add note").click();
  await expect(page.getByText("Analyst note").first()).toBeVisible();
  await button("Create alert").click();
  await dialog.getByLabel("Title").fill("Training alert");
  await submit();
  await button("Change status").click();
  await button("In Review").click();
  await expect(page.locator("header .badge").first()).toHaveText("In Review");
  await button("Escalate to incident").click();
  await dialog.getByLabel("Title").fill("Training incident");
  await submit();
  await expect(
    page.getByRole("heading", { name: "Training incident" }),
  ).toBeVisible();
  await button("Assign").click();
  await dialog
    .getByLabel("Assigned analyst")
    .selectOption({ label: "Jordan Lee" });
  await submit();
  await expect(page.locator("dd").getByText("Jordan Lee")).toBeVisible();
  await page.getByLabel("Event type").selectOption("timeline");
  await page.getByPlaceholder("Add a note…").fill("Timeline test");
  await button("Add timeline event").click();
  await expect(page.getByText("Timeline test")).toBeVisible();
  await button("Generate report").click();
  await submit();
  await expect(page.getByText("Report preview")).toBeVisible();
  const file = page.waitForEvent("download");
  await page.getByRole("link", { name: "PDF", exact: true }).click();
  expect((await file).suggestedFilename()).toMatch(/pdf$/);
});
test("all navigation, creation, validation and empty results", async ({
  page,
}) => {
  await access(page, "Admin");
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  for (const link of await page.locator("nav a").all()) {
    await link.click();
    await expect(page.locator("main h1")).toBeVisible();
    await expect(page.locator("main .error")).toHaveCount(0);
  }
  await page.getByRole("link", { name: "IOC Intelligence" }).click();
  await page.getByRole("button", { name: "Create IOC" }).click();
  await page.locator("dialog").getByLabel("IOC value").fill("invalid value");
  await page.locator("dialog footer .primary").click();
  await expect(page.locator("dialog .error")).toBeVisible();
  await page
    .locator("dialog")
    .getByLabel("IOC value")
    .fill("test-browser.example");
  await page.locator("dialog footer .primary").click();
  await expect(
    page.getByRole("heading", { name: "test-browser.example" }),
  ).toBeVisible();
  await page.getByRole("link", { name: "IOC Intelligence" }).first().click();

  await page
    .getByPlaceholder("Search ioc intelligence…")
    .fill("non-existent-indicator-never");
  await expect(page.getByText("No records match your filters")).toBeVisible();
  expect(errors).toEqual([]);
});
test("viewer cannot change intelligence or access administration", async ({
  page,
}) => {
  await access(page, "Viewer");
  await expect(page.getByRole("link", { name: "Administration" })).toHaveCount(
    0,
  );
  await page.goto("/administration");
  await expect(
    page.getByText("Your role does not have access to this page."),
  ).toBeVisible();
  await page.getByRole("link", { name: "IOC Intelligence" }).click();
  await expect(page.getByRole("button", { name: "Create IOC" })).toHaveCount(0);
});
test("import and match internal events", async ({ page }) => {
  await access(page, "Admin");
  await page.getByRole("link", { name: "IOC Intelligence" }).click();
  await page.getByRole("button", { name: "Import", exact: true }).click();
  const dialog = page.locator("dialog");
  await dialog
    .locator("input[type=file]")
    .setInputFiles("../examples/indicators.json");
  await dialog.getByRole("button", { name: "Import", exact: true }).click();
  await expect(dialog.getByText(/0 rejected/)).toBeVisible();
  await dialog.getByText("Done").click();
  await page.getByRole("link", { name: "Internal Detection" }).click();
  await page.getByRole("button", { name: "Upload logs" }).click();
  await dialog
    .locator("input[type=file]")
    .setInputFiles("../examples/events.csv");
  await dialog.getByRole("button", { name: "Match indicators" }).click();
  await expect(dialog.getByText("2 matches from 3 events")).toBeVisible();
});
test("source sync, job completion and relationship map", async ({ page }) => {
  await access(page, "Admin");
  await page.getByRole("link", { name: "Data Sources" }).click();
  await page.getByRole("link", { name: "AbuseIPDB" }).click();
  await page.getByRole("button", { name: "Test connection" }).click();
  await expect(
    page.locator("dd").getByText(/provider available/),
  ).toBeVisible();
  await page.getByRole("button", { name: "Sync now" }).click();
  await expect(page.locator("header .badge").first()).toHaveText("Completed");
  await page.getByRole("link", { name: "Correlations" }).click();
  await expect(page.locator("svg.graph")).toBeVisible();
  const file = page.waitForEvent("download");
  await page.getByRole("button", { name: "PNG", exact: true }).click();
  expect((await file).suggestedFilename()).toMatch(/png$/);
  await page.getByRole("button", { name: "Timeline", exact: true }).click();
  await expect(page.locator(".timeline")).toBeVisible();
  await page.getByRole("link", { name: "System Health" }).click();
  await page.reload();
  await expect(
    page.getByRole("heading", { name: "System Health" }),
  ).toBeVisible();
});
test("administrator issues and revokes a collector", async ({ page }) => {
  await access(page, "Admin");
  await page.getByRole("link", { name: "Connections" }).click();
  await expect(page.getByText("Public reputation feeds")).toBeVisible();
  await page.getByLabel("Collector name").fill("SIEM fixture");
  await page.getByRole("button", { name: "Issue token" }).click();
  await expect(page.locator("dialog input")).toBeVisible();
  await page.getByRole("button", { name: "Done", exact: true }).click();
  page.once("dialog", (d) => d.accept());
  await page
    .getByRole("button", { name: "Revoke", exact: true })
    .first()
    .click();
  await expect(page.getByText("SIEM fixture")).toHaveCount(0);
});
test("filter controls and narrow-screen navigation", async ({ page }) => {
  await access(page, "Admin");
  await page.getByRole("link", { name: "IOC Intelligence" }).first().click();
  const ready = page.waitForResponse((r) =>
    r.url().includes("lookups/filters/iocs"),
  );
  await page.getByRole("button", { name: "Filters", exact: true }).click();
  expect((await ready).status()).toBe(200);
  const type = page.locator(".filters select").first();
  await type.selectOption({ label: "Domain" });
  await expect(page).toHaveURL(/type=Domain/);
  await expect(page.locator("tbody tr").first()).toContainText("Domain");
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/connections");
  await expect(page.getByText("Public reputation feeds")).toBeVisible();
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(392);
});
