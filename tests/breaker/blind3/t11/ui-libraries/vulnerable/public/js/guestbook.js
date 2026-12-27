$(function () {
  $.getJSON("/api/guestbook", function (entries) {
    entries.forEach(function (entry) {
      $("#guestbook").append("<li><em>" + entry.name + "</em> " + entry.message + "</li>");
    });
  });
});
