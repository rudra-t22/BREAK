from django.urls import path

from catalog import views

book_list = views.BookViewSet.as_view({"get": "list", "post": "create"})
book_detail = views.BookViewSet.as_view({"get": "retrieve", "delete": "destroy"})
book_new = views.BookViewSet.as_view(
    {"get": "new_arrivals"}, **views.BookViewSet.new_arrivals.kwargs
)

urlpatterns = [
    path("books/", book_list),
    path("books/new/", book_new),
    path("books/<int:pk>/", book_detail),
    path("branches/<int:pk>/", views.BranchDetail.as_view()),
    path("export/", views.StockExport.as_view()),
    path("import/", views.ImportBooks.as_view()),
]
