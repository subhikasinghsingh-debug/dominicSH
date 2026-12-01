(() => {
    if (!("serviceWorker" in navigator)) return;
    window.addEventListener("load", () => {
        let controlled = Boolean(navigator.serviceWorker.controller);
        let reloading = false;

        const showUpdate = (registration) => {
            if (document.getElementById("pwa-update-notice")) return;

            const notice = document.createElement("aside");
            notice.id = "pwa-update-notice";
            notice.setAttribute("role", "status");
            notice.setAttribute("aria-live", "polite");
            notice.style.cssText =
                "position:fixed;z-index:10000;right:16px;bottom:16px;max-width:calc(100vw - 32px);" +
                "padding:14px 18px;border-radius:12px;background:#173d2e;color:#fff;" +
                "box-shadow:0 6px 24px #0003;font:14px system-ui,sans-serif";
            notice.append("A new SCHOOL COMMAND version is ready. ");

            const updateButton = document.createElement("button");
            updateButton.type = "button";
            updateButton.textContent = "Reload";
            updateButton.style.cssText =
                "margin-left:10px;padding:7px 12px;border:0;border-radius:8px;" +
                "background:#fff;color:#173d2e;font-weight:700;cursor:pointer";
            updateButton.addEventListener("click", () => {
                registration.waiting?.postMessage("SKIP_WAITING");
            });
            notice.append(updateButton);
            document.body.append(notice);
        };

        navigator.serviceWorker.addEventListener("controllerchange", () => {
            if (!controlled) {
                controlled = true;
                return;
            }
            if (reloading) return;
            reloading = true;
            window.location.reload();
        });

        navigator.serviceWorker.register("/static/service-worker.js", {
            scope: "/",
            updateViaCache: "none"
        }).then((registration) => {
            if (registration.waiting && controlled) showUpdate(registration);

            registration.addEventListener("updatefound", () => {
                const installing = registration.installing;
                if (!installing) return;
                installing.addEventListener("statechange", () => {
                    if (installing.state !== "installed") return;
                    if (navigator.serviceWorker.controller) {
                        showUpdate(registration);
                    } else {
                        installing.postMessage("SKIP_WAITING");
                    }
                });
            });

            registration.update().catch((error) =>
                console.error("SCHOOL COMMAND service worker update:", error)
            );
        }).catch((error) =>
            console.error("SCHOOL COMMAND service worker:", error)
        );
    });
})();
