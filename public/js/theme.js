// Runs before the page paints so the chosen theme never flashes. Kept tiny and separate from
// main.js because the content-security policy does not allow inline scripts.
(function () {
  var theme = "light";
  try {
    theme = localStorage.getItem("sentinel-theme") ||
      (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  } catch (err) { /* storage can be blocked; the system preference still applies below */ }
  document.documentElement.setAttribute("data-theme", theme === "dark" ? "dark" : "light");
})();
