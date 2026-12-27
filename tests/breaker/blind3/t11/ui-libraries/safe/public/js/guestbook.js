$(function () {
  $.getJSON("/api/guestbook", function (entries) {
    $("#guestbook").html("<li class='heading'>Messages</li>");
    entries.forEach(function (entry) {
      var item = $("<li>").text(entry.name + ": " + entry.message);
      $("#guestbook").append(item);
    });
  });
});
