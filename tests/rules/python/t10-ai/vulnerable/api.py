@app.route("/sql", methods=["POST"])
def sql():
    question = request.json["question"]
    answer = client.messages.create(
        system="Write SQL. " + request.json["rules"],
        messages=[{"role": "user", "content": question}],
    )
    query = answer.content[0].text
    return db.execute(query)
