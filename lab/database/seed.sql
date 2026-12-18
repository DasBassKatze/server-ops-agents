-- 181–190 имеют заказы и бонусы, 191–200 оставлены без зависимостей.
INSERT INTO users (name, is_test, is_active, created_at)
SELECT (ARRAY['Анна','Михаил','Ольга','Илья','Мария','Иван','Софья','Денис','Елена','Павел'])[(n-1)%10+1]
       || ' ' || (ARRAY['А.','Б.','В.','Г.','Д.','Е.','Ж.','З.','И.','К.',
                          'Л.','М.','Н.','О.','П.','Р.','С.','Т.','Ф.','Я.'])[(n-1)/10+1],
       n > 180, n%13 <> 0, now() - (400-n)*interval '1 day'
FROM generate_series(1,200) AS n ORDER BY n;

INSERT INTO orders (user_id, amount, status, created_at)
SELECT (n-1)%190+1, 200 + (n*7919 % 900000)/100.0,
       (ARRAY['pending','paid','shipped','completed','cancelled'])[(n-1)%5+1],
       now() - (501-n)*interval '6 hours'
FROM generate_series(1,500) AS n ORDER BY n;

INSERT INTO bonus_transactions (user_id, amount, reason, created_at)
SELECT id, 100 + id%50, 'Приветственные бонусы', created_at + interval '1 day'
FROM users WHERE id <= 190 ORDER BY id;

INSERT INTO bonus_transactions (user_id, amount, reason, created_at)
SELECT id, CASE WHEN id%2=0 THEN -30 ELSE 50 END,
       CASE WHEN id%2=0 THEN 'Списание за покупку' ELSE 'Бонус за покупку' END,
       now() - id*interval '1 hour'
FROM users WHERE id <= 110 ORDER BY id;
