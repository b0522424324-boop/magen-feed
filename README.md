# magen-feed

מאגר האיומים של אפליקציית "מגן פלוס". GitHub Actions בונה אותו מחדש כל שעה ושומר אותו בענף `feed`:

- `feed.json`: כללי הזיהוי, דומיינים חדשים ומידע על המאגר. האפליקציה בודקת אותו כל שעה.
- `domains.bin`: המאגר המלא (מעל 750,000 דומיינים) בצורה דחוסה. מתעדכן לכל היותר פעם ב-12 שעות.

## התקנה

1. צור מאגר **ציבורי** בשם `magen-feed` והעלה אליו את כל הקבצים, כולל התיקייה `.github`.
2. פתח את Actions, בחר `update-feed` ולחץ Run workflow.
3. באפליקציה: מאגר האיומים, ושם כתוב `שם-המשתמש-שלך/magen-feed`.

## שינוי כללים

ערוך את `rules.json`. השינוי מגיע לטלפון בלי להתקין גרסה חדשה.
`trusted` הם אתרים מוכרים, `signals` הם ביטויים, ו-`combos` הם השילובים שמפעילים התראה.

GitHub עשוי להשהות עדכונים מתוזמנים אחרי 60 יום בלי פעילות במאגר. אם זה קורה, הפעל אותם שוב במסך Actions.
עד אז האפליקציה ממשיכה לעבוד עם המאגר האחרון שהורידה.

## מקורות ורישיונות

- [Phishing.Database](https://github.com/mitchellkrogza/Phishing.Database): MIT
- [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists): GPL-3.0
- [The Block List Project](https://github.com/blocklistproject/Lists): Unlicense
- [Stalkerware Indicators](https://github.com/AssoEchap/stalkerware-indicators) של Echap: רוגלות מוכרות, CC BY 4.0
- [top-sites](https://github.com/Kikobeats/top-sites): רשימת אתרים פופולריים, למניעת טעויות

הקבצים בענף `feed` מבוססים על המקורות האלה ומופצים תחת GPL-3.0.
