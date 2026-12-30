// The search term comes from the URL and is written as HTML.
const params = new URLSearchParams(location.search);
const term = params.get("q");

function showResults(count) {
  const box = document.getElementById("results");
  box.innerHTML = `<p>${count} results for <b>${term}</b></p>`;
}
