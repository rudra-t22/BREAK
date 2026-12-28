from flask import Flask, render_template

app = Flask(__name__)


@app.route("/admin")
def admin_panel():
    users = User.query.all()
    return render_template("admin.html", users=users)


@app.route("/admin/delete/<int:user_id>", methods=["POST"])
def delete_user(user_id):
    db.session.delete(User.query.get(user_id))
    db.session.commit()
    return "ok"
