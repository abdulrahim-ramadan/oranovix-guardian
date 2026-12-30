// HTML built from variables of unknown origin (function parameters).
function renderRow(label, amount) {
  const row = document.createElement("tr");
  row.innerHTML = `<th>${label}</th>
    <td>${amount}</td>`;
  return row;
}
