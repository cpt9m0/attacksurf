// Alpine components. The CSP build of Alpine only runs components registered here
// (no inline expressions are evaluated), so all client-side behavior lives in this file.
document.addEventListener("alpine:init", function () {
  "use strict";

  window.Alpine.data("themeToggle", function () {
    var root = document.documentElement;
    return {
      // "true"/"false" string for aria-pressed: screen readers announce the current theme.
      pressed: root.getAttribute("data-theme") === "dark" ? "true" : "false",
      init: function () {
        var self = this;
        window.addEventListener("storage", function (event) {
          if (event.key !== "theme") return;
          if (event.newValue !== "light" && event.newValue !== "dark") return;
          root.setAttribute("data-theme", event.newValue);
          self.pressed = event.newValue === "dark" ? "true" : "false";
        });
      },
      toggle: function () {
        var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
        root.setAttribute("data-theme", next);
        this.pressed = next === "dark" ? "true" : "false";
        try {
          window.localStorage.setItem("theme", next);
        } catch (e) {
          // Not persisted; the choice still applies to this page.
        }
      },
    };
  });

  // components/confirm.html: a native modal <dialog> (focus trap, Escape and backdrop inertness
  // come from the browser).
  window.Alpine.data("confirmDialog", function () {
    return {
      open: function () {
        this.$refs.dialog.showModal();
      },
      close: function () {
        this.$refs.dialog.close();
      },
    };
  });

  // components/verification.html and pages/finding_detail.html: copy a DNS TXT record or
  // evidence block to the clipboard. The Clipboard API needs a secure context; elsewhere the
  // code block stays selectable by hand.
  window.Alpine.data("copyField", function () {
    return {
      copied: false,
      get label() {
        return this.copied ? "Copied" : "Copy record";
      },
      get evidenceLabel() {
        return this.copied ? "Copied" : "Copy";
      },
      get pressed() {
        return this.copied ? "true" : "false";
      },
      copy: function () {
        var self = this;
        var source = this.$refs.value || this.$root.querySelector(".evidence-body");
        if (!source || !navigator.clipboard) return;
        navigator.clipboard.writeText(source.textContent).then(function () {
          self.copied = true;
          window.setTimeout(function () {
            self.copied = false;
          }, 2000);
        });
      },
    };
  });

  // pages/assets.html: tabbed intake card ("Add a domain" | "Add a URL" | "Add a git repo" | "Upload a codebase" | "Upload a binary").
  // Without JS all panels remain visible in the DOM.
  window.Alpine.data("assetIntake", function () {
    return {
      tab: "domain",
      init: function () {
        var initial = this.$el.dataset.initialTab;
        if (
          initial === "url" ||
          initial === "repo_url" ||
          initial === "repo" ||
          initial === "binary" ||
          initial === "domain"
        ) {
          this.tab = initial;
        }
      },
      get domainSelected() {
        return this.tab === "domain" ? "true" : "false";
      },
      get urlSelected() {
        return this.tab === "url" ? "true" : "false";
      },
      get repoUrlSelected() {
        return this.tab === "repo_url" ? "true" : "false";
      },
      get repoSelected() {
        return this.tab === "repo" ? "true" : "false";
      },
      get binarySelected() {
        return this.tab === "binary" ? "true" : "false";
      },
      get domainHidden() {
        return this.tab !== "domain";
      },
      get urlHidden() {
        return this.tab !== "url";
      },
      get repoUrlHidden() {
        return this.tab !== "repo_url";
      },
      get repoHidden() {
        return this.tab !== "repo";
      },
      get binaryHidden() {
        return this.tab !== "binary";
      },
      selectDomain: function () {
        this.tab = "domain";
      },
      selectUrl: function () {
        this.tab = "url";
      },
      selectRepoUrl: function () {
        this.tab = "repo_url";
      },
      selectRepo: function () {
        this.tab = "repo";
      },
      selectBinary: function () {
        this.tab = "binary";
      },
    };
  });

  // pages/_ai_settings_form.html: confirm before overwriting an existing saved API key.
  window.Alpine.data("aiSettingsForm", function () {
    return {
      confirmed: false,
      init: function () {
        var self = this;
        this.$el.addEventListener("htmx:confirm", function (event) {
          if (self.needsConfirm()) {
            event.preventDefault();
            self.openReplaceDialog();
          }
        });
      },
      needsConfirm: function () {
        if (this.confirmed) return false;
        if (this.$el.dataset.hasKey !== "true") return false;
        var input = this.$el.querySelector('input[name="api_key"]');
        return Boolean(input && input.value.trim().length > 0);
      },
      openReplaceDialog: function () {
        if (this.$refs.replaceDialog && !this.$refs.replaceDialog.open) {
          this.$refs.replaceDialog.showModal();
        }
      },
      onSubmit: function (event) {
        if (this.needsConfirm()) {
          event.preventDefault();
          this.openReplaceDialog();
        }
      },
      cancelReplace: function () {
        if (this.$refs.replaceDialog) {
          this.$refs.replaceDialog.close();
        }
      },
      confirmReplace: function () {
        var self = this;
        this.confirmed = true;
        if (this.$refs.replaceDialog) {
          this.$refs.replaceDialog.close();
        }
        this.$el.requestSubmit();
        window.setTimeout(function () {
          self.confirmed = false;
        }, 0);
      },
    };
  });

  // pages/github_repos.html: select-all checkbox and selected repository count.
  window.Alpine.data("repoPicker", function () {
    return {
      selectedCount: 0,
      init: function () {
        this.sync();
      },
      get summary() {
        if (this.selectedCount === 0) return "None selected";
        return this.selectedCount === 1
          ? "1 repository selected"
          : this.selectedCount + " repositories selected";
      },
      toggleAll: function () {
        var checked = Boolean(this.$refs.all && this.$refs.all.checked);
        var items = this.$root.querySelectorAll("input[data-repo-item]");
        for (var i = 0; i < items.length; i++) {
          items[i].checked = checked;
        }
        this.sync();
      },
      sync: function () {
        var items = this.$root.querySelectorAll("input[data-repo-item]");
        var checked = this.$root.querySelectorAll("input[data-repo-item]:checked").length;
        this.selectedCount = checked;
        if (this.$refs.all) {
          this.$refs.all.checked = items.length > 0 && checked === items.length;
        }
      },
    };
  });
});

// pages/_finding_results.html: bulk selection count and "select all". This is deliberately
// plain DOM code, not an Alpine component: the strict CSP build does not reliably run event
// handlers on the re-rendered table, and selection is only a progressive enhancement (the server
// owns the cap, the required comment and all-or-nothing application).
document.addEventListener("change", function (event) {
  "use strict";
  var target = event.target;
  if (!(target instanceof HTMLInputElement) || target.type !== "checkbox") return;
  var form = target.closest(".bulk-form");
  if (!form) return;
  var items = form.querySelectorAll("input[data-bulk-item]");
  if (target.matches("[data-bulk-all]")) {
    for (var i = 0; i < items.length; i++) {
      items[i].checked = target.checked;
    }
  }
  var selected = form.querySelectorAll("input[data-bulk-item]:checked").length;
  var count = form.querySelector("[data-bulk-count]");
  if (count) {
    count.textContent =
      selected === 0
        ? "None selected"
        : selected + (selected === 1 ? " finding selected" : " findings selected");
  }
  var bar = form.querySelector(".bulk-bar");
  if (bar) {
    bar.setAttribute("data-has-selection", selected > 0 ? "true" : "false");
  }
  var all = form.querySelector("[data-bulk-all]");
  if (all) {
    all.checked = items.length > 0 && selected === items.length;
  }
});

// layouts/base.html: on phones the nav is one horizontally scrolling row (DESIGN.md §4). Six items
// (#97 added Repositories) no longer fit in 390px, so the current page's tab can start out of
// view; bring it to the start of the row on load, the way a tab bar reads. Only the nav's own
// scrollLeft moves, never the page.
document.addEventListener("DOMContentLoaded", function () {
  "use strict";
  var nav = document.querySelector(".sidenav");
  if (!nav || nav.scrollWidth <= nav.clientWidth) return;
  var current = nav.querySelector("a[aria-current]");
  if (!current) return;
  var navBox = nav.getBoundingClientRect();
  var itemBox = current.getBoundingClientRect();
  if (itemBox.left >= navBox.left && itemBox.right <= navBox.right) return;
  nav.scrollLeft += itemBox.left - navBox.left - 8;
});
