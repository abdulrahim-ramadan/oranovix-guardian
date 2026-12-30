// Static HTML: the markup is fixed, all data is written with textContent.
function holidayChip(day, name) {
  const chip = document.createElement("li");
  chip.innerHTML = `
    <span class="holiday-date" aria-hidden="true">
      <span class="holiday-day"></span>
    </span>`;
  chip.querySelector(".holiday-day").textContent = day;
  chip.title = name;
  return chip;
}
