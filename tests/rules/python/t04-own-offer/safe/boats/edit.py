@app.post("/boats/<int:boat_id>")
@login_required
def edit_boat(boat_id):
    boat = Boat.query.filter_by(id=boat_id, owner_id=current_user.id).first_or_404()
    boat.price = int(request.form["price"])
    db.session.commit()
    return redirect("/booking")
