const form = document.getElementById("checkForm");
const input = document.getElementById("urlInput");
const result = document.getElementById("result");

form.addEventListener("submit", async function(event) {
    event.preventDefault();

    const url = input.value.trim();

    if (!url) {
        result.textContent = "Please enter a website URL.";
        return;
    }

    result.textContent = "Checking URL...";

    try {
        const response = await fetch("/check", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ url: url })
        });

        const data = await response.json();

        result.textContent = data.message;

        result.className =
            data.status === "warning" ? "Suspicious" : "Safe";

    } catch (error) {
        result.textContent =
            "Unable to connect to the Python server. Please try again.";
    }
});
