(() => {
    const script = document.currentScript;
    const remaining = Number(script.dataset.remainingMs);
    const deadline = Date.now() + remaining;
    const monotonicDeadline = performance.now() + remaining;
    const expiredUrl = script.dataset.expiredUrl;

    function checkExpiration() {
        if (Date.now() >= deadline || performance.now() >= monotonicDeadline) {
            window.location.replace(expiredUrl);
        }
    }

    window.setTimeout(checkExpiration, Math.max(0, deadline - Date.now()));
    window.addEventListener("pageshow", checkExpiration);
    document.addEventListener("visibilitychange", checkExpiration);
})();
