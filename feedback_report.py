from app import db
with db() as c:
 for rating,comment,created in c.execute("SELECT rating,comment,datetime(created,'unixepoch') FROM feedback ORDER BY id"):
  print(f'{created} | {rating}/5 | {comment}')
