document.addEventListener("DOMContentLoaded", () => {
    // Tab switching on detail/settings pages
    document.querySelectorAll("[data-tab-group]").forEach((group) => {
        const buttons = group.querySelectorAll(".tab-btn");
        const groupId = group.getAttribute("data-tab-group");
        const panels = document.querySelectorAll(`[data-tab-panel-group="${groupId}"]`);

        buttons.forEach((btn) => {
            btn.addEventListener("click", () => {
                const target = btn.getAttribute("data-tab-target");
                buttons.forEach((b) => b.classList.remove("active"));
                panels.forEach((p) => p.classList.remove("active"));
                btn.classList.add("active");
                const panel = document.getElementById(target);
                if (panel) panel.classList.add("active");
            });
        });
    });

    // Submit button loading indicator for forms
    document.querySelectorAll("form[data-loading]").forEach((form) => {
        form.addEventListener("submit", () => {
            const btn = form.querySelector('button[type="submit"]');
            if (btn) {
                btn.disabled = true;
                btn.innerHTML = '<span class="loading-spinner"></span> Processing...';
            }
        });
    });
});
