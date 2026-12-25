(function () {
  function fallbackCopy(text) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.left = "-9999px";
    document.body.appendChild(area);
    area.select();
    var ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (err) {
      ok = false;
    }
    document.body.removeChild(area);
    return ok;
  }

  function markCopied(button) {
    var previous = button.textContent;
    button.textContent = "Copied";
    window.setTimeout(function () {
      button.textContent = previous;
    }, 1400);
  }

  document.querySelectorAll("[data-copy]").forEach(function (button) {
    button.addEventListener("click", function () {
      var id = button.getAttribute("data-copy");
      var block = id ? document.getElementById(id) : null;
      if (!block) return;
      var text = block.innerText;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          markCopied(button);
        }).catch(function () {
          if (fallbackCopy(text)) markCopied(button);
        });
        return;
      }
      if (fallbackCopy(text)) markCopied(button);
    });
  });
})();
