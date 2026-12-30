"""Optional real Chromium UI smoke: pip install playwright; playwright install chromium."""
import os
from playwright.sync_api import sync_playwright,expect
from smoke import run

def verify(base):
    with sync_playwright() as p:
        browser=p.chromium.launch(headless=True,executable_path=os.getenv("CHROMIUM_PATH") or None)
        page=browser.new_page(viewport={"width":1440,"height":950},accept_downloads=True)
        errors=[];page.on("pageerror",lambda err:errors.append(str(err)))
        page.goto(base)
        expect(page.get_by_text("Demo loaded. Select Run security review.")).to_be_visible()
        page.get_by_role("button",name="Run security review").click()
        expect(page.locator("#gate")).to_have_text("FAIL")
        expect(page.get_by_text("advisory match",exact=True).first).to_be_visible()
        page.get_by_role("button",name="Dependencies").click()
        expect(page.get_by_text("example-insecure-lib",exact=True)).to_be_visible()
        with page.expect_download() as d:page.get_by_role("button",name="CycloneDX SBOM").click()
        assert d.value.suggested_filename=="securebuild-sbom.json"
        page.get_by_role("button",name="Findings").click()
        page.locator("#severity").select_option("high")
        expect(page.locator(".finding")).to_have_count(4)
        screenshot=os.getenv("SECUREBUILD_SCREENSHOT")
        if screenshot:page.screenshot(path=screenshot,full_page=True)
        page.get_by_role("button",name="Remediated demo").click()
        page.get_by_role("button",name="Run security review").click()
        expect(page.locator("#gate")).to_have_text("PASS FIXTURE ONLY")
        page.set_viewport_size({"width":390,"height":844})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        assert not errors,errors
        browser.close()
        print("Chromium smoke passed: demo gates, dependency tab, severity filter, SBOM download, mobile width.")
if __name__=="__main__":run(verify)
