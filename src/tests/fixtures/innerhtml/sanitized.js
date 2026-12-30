// Rich text from the URL, passed through DOMPurify before it is written.
import DOMPurify from "dompurify";

const html = new URLSearchParams(location.search).get("note");
document.getElementById("note").innerHTML = DOMPurify.sanitize(html);
