from flask_login import UserMixin

from storage import register_user, user_exists, verify_user


class User(UserMixin):
    def __init__(self, username):
        self.id = username
        self.username = username
