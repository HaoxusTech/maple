"""Regular hours of the fictional Willow Street Studio."""

import argparse
from datetime import date


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("day", type=date.fromisoformat, help="Local date (YYYY-MM-DD)")
    day = parser.parse_args().day
    if day.weekday() == 6:
        hours = "closed"
    elif day.weekday() == 5:
        hours = "10:00-14:00"
    else:
        hours = "09:00-18:00"
    print(f"{day} {hours} (Toronto local time)")


if __name__ == "__main__":
    main()
