/**
 * Nuclide Research ||| - Permanent 301 redirect buy.nuclide-research.com -> https://www.nuclide-research.com/
 * All software, Presentation Team source code, and research data are 100% free and open source (GNU GPL v3.0).
 */

export const TARGET_ORIGIN = "https://www.nuclide-research.com";

const DOWNLOAD_REDIRECTS = Object.freeze({
  "/sample-audit-report.pdf": "/downloads/sample-audit-report.pdf",
  "/sample-audit-findings.sarif.json": "/downloads/sample-audit-findings.sarif.json",
  "/SHA384SUMS.sample-audit.txt": "/downloads/SHA384SUMS.sample-audit.txt"
});

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (Object.prototype.hasOwnProperty.call(DOWNLOAD_REDIRECTS, url.pathname)) {
      return Response.redirect(`${TARGET_ORIGIN}${DOWNLOAD_REDIRECTS[url.pathname]}`, 301);
    }
    return Response.redirect(`${TARGET_ORIGIN}/`, 301);
  }
};
