
document.addEventListener("DOMContentLoaded", () => {
    const intro = document.getElementById("intro");
    const enterBtn = document.getElementById("enterBtn");
    const menuToggle = document.getElementById("menuToggle");
    const navLinks = document.getElementById("navLinks");

    if (sessionStorage.getItem("securegate_intro_seen")) {
        intro.classList.add("hide");
    }

    enterBtn.addEventListener("click", () => {
        intro.classList.add("hide");
        sessionStorage.setItem("securegate_intro_seen", "yes");
    });

    menuToggle.addEventListener("click", () => {
        navLinks.classList.toggle("open");
    });

    navLinks.querySelectorAll("a").forEach(link => {
        link.addEventListener("click", () => {
            navLinks.classList.remove("open");
        });
    });
});
