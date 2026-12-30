document
    .getElementById("loginForm")
    .addEventListener("submit", async function (event) {

        event.preventDefault();

        const username =
            document.getElementById("username").value;

        const password =
            document.getElementById("password").value;

        const message =
            document.getElementById("message");

        try {

            const response = await fetch("/api/auth/login", {

                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    username: username,
                    password: password
                })

            });

            const data = await response.json();

            if (!response.ok) {

                message.textContent =
                    data.message || "Login failed";

                message.style.color = "#ff3b5c";

                return;
            }

            message.textContent =
                "Login successful!";

            message.style.color = "#4cde80";

            // Save logged-in user
            localStorage.setItem(
                "sentinelUser",
                JSON.stringify(data)
            );

            // Redirect to dashboard
            setTimeout(() => {

                window.location.href = "/dashboard";

            }, 700);

        } catch (error) {

            console.error(error);

            message.textContent =
                "Server error. Please try again.";

            message.style.color = "#ff3b5c";
        }

    });