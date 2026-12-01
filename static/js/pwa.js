(() => {
    if (!("serviceWorker" in navigator)) return;
    window.addEventListener("load", () => {
        navigator.serviceWorker.register("/static/service-worker.js", { scope: "/" })
            .catch((error) => console.error("SCHOOL COMMAND service worker:", error));
    });
})();
