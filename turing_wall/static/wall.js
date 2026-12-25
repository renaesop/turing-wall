function updateCountdowns() {
  for (const element of document.querySelectorAll("[data-expires]")) {
    const left = Math.ceil(Number(element.dataset.expires) - Date.now() / 1000);
    element.textContent = left <= 0 ? "已到期" : "剩余 " + [Math.floor(left / 3600), Math.floor(left / 60) % 60, left % 60]
        .map(n => String(n).padStart(2, "0")).join(":");
  }
}
updateCountdowns();
setInterval(updateCountdowns, 1000);
document.body.addEventListener("htmx:responseError", e => {
  document.getElementById("alert").textContent = e.detail.xhr.responseText || "操作失败，请稍后重试";
});
setTimeout(() => { if (!document.hidden) location.reload(); }, 60000);
