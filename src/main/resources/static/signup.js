document
    .getElementById("signupForm")
    .addEventListener("submit", async function (event) {

        event.preventDefault();

        const name =
            document.getElementById("name").value;

        const email =
            document.getElementById("email").value;

        const username =
            document.getElementById("username").value;

        const password =
            document.getElementById("password").value;

        const confirmPassword =
            document.getElementById("confirmPassword").value;

        const message =
            document.getElementById("message");


        // Password check
        if (password !== confirmPassword) {

            message.textContent =
                "Passwords do not match";

            message.style.color = "#ff3b5c";

            return;
        }


        try {

            const response = await fetch(
                "/api/auth/signup",
                {
                    method: "POST",

                    headers: {
                        "Content-Type": "application/json"
                    },

                    body: JSON.stringify({
                        name: name,
                        email: email,
                        username: username,
                        password: password
                    })
                }
            );

            const data = await response.json();


            if (!response.ok) {

                message.textContent =
                    data.message || "Signup failed";

                message.style.color = "#ff3b5c";

                return;
            }


            message.textContent =
                "Account created successfully!";

            message.style.color = "#4cde80";


            setTimeout(() => {

                window.location.href =
                    "/login.html";

            }, 1000);


        } catch (error) {

            console.error(error);

            message.textContent =
                "Server error. Please try again.";

            message.style.color = "#ff3b5c";
        }

    });