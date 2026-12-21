from datetime import date


def overdue(due: date, today: date) -> bool:
    """Whether a task is overdue."""
    return due <= today
