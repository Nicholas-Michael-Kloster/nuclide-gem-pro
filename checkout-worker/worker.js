/**
 * Nuclide Research ||| - Redirect buy.nuclide-research.com -> https://www.nuclide-research.com/
 * All downloads live directly on https://www.nuclide-research.com/.
 */

export const TARGET_ORIGIN = "https://www.nuclide-research.com";

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/sample-audit-report.pdf") {
      return Response.redirect(`${TARGET_ORIGIN}/downloads/sample-audit-report.pdf`, 301);
    }
    return Response.redirect(`${TARGET_ORIGIN}/`, 301);
  }
};
