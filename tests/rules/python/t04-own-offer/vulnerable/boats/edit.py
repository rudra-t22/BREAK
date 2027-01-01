@app.post("/boats/<int:boat_id>")
@login_required
def edit_boat(boat_id):
    boat = Boat.query.filter_by(id=boat_id).first_or_404()
    total = int(request.form["price"])
    db.session.add(Booking(boat_id=boat.id, guest_id=current_user.id, total=total))
    db.session.commit()
    return redirect("/booking")
