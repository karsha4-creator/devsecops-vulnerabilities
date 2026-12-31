
const scanForm = document.getElementById("scanForm");
const repoUrl = document.getElementById("repoUrl");
const scanButton = document.getElementById("scanButton");
const scanStatus = document.getElementById("scanStatus");

scanForm.addEventListener("submit", async (event) => {
    event.preventDefault();

    const url = repoUrl.value.trim();

    scanButton.disabled = true;
    scanButton.textContent = "Scanning...";
    scanStatus.textContent = "Connecting to repository...";

    try {
        const response = await fetch("/scan", {
    method: "POST",
    headers: {
        "Content-Type": "application/json"
    },
    body: JSON.stringify({
        repo_url: url
    })
});

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Scan request failed");
        }

        scanStatus.textContent =
            `${data.message} | Repository: ${data.repository} | Files detected: ${data.files_detected} | ${data.scanner_status}`;

    } catch (error) {
        scanStatus.textContent = "Error: " + error.message;
    } finally {
        scanButton.disabled = false;
        scanButton.textContent = "Start Scan ↗";
    }
});
