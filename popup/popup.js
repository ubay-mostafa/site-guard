const scanBtn = document.getElementById("scan-btn");
const output = document.getElementById("output");

scanBtn.addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  output.textContent = `Active tab:\n${tab.title}\n${tab.url}`;
  console.log("Tab object:", tab);
});