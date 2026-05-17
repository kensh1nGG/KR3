Контрольная работа №3 - FastAPI

Установка и запуск

Установка зависимостей
pip install -r requirements.txt

Запуск приложения
uvicorn main:app --reload

Переменные окружения

Создайте файл `.env`:

MODE=DEV
DOCS_USER=admin
DOCS_PASSWORD=admin

Тестирование эндпоинтов

Задание 6.1 - Basic Auth

Неправильные данные
curl -u wrong:wrong http://localhost:8000/login-basic

Правильные данные
curl -u user:pass http://localhost:8000/login-basic

Задание 6.2 - PassLib + регистрация

Регистрация
curl -X POST -H "Content-Type: application/json" \
  -d '{"username":"user1","password":"correctpass"}' \
  http://localhost:8000/register

Логин
curl -u user1:correctpass http://localhost:8000/login

Неверный пароль
curl -u user1:wrongpass http://localhost:8000/login


Задание 6.3 - Документация по режимам

DEV режим - с авторизацией
curl -u admin:admin http://localhost:8000/docs

PROD режим - возвращает 404
MODE=PROD uvicorn main:app

Задание 6.4 - JWT

Получить токен
curl -X POST "http://localhost:8000/token?username=user1&password=correctpass"

Защищенный ресурс
curl -H "Authorization: Bearer YOUR_TOKEN" \
  http://localhost:8000/protected_resource


Задание 6.5 - Rate Limiting

Регистрация с лимитом 1/мин
curl -X POST -H "Content-Type: application/json" \
  -d '{"username":"user2","password":"pass123"}' \
  http://localhost:8000/register-rate

Логин с лимитом 5/мин
curl -X POST -H "Content-Type: application/json" \
  -d '{"username":"user1","password":"correctpass"}' \
  http://localhost:8000/login-rate


Задание 7.1 - RBAC

Назначить роль
curl -X POST "http://localhost:8000/assign-role?username=user1&role=admin"

Доступ для админа (нужен JWT токен)
curl -H "Authorization: Bearer TOKEN" \
  http://localhost:8000/admin-only


Задание 8.1 - SQLite регистрация

curl -X POST -H "Content-Type: application/json" \
  -d '{"username":"test_user","password":"12345"}' \
  http://localhost:8000/register-db


Задание 8.2 - CRUD Todo

Создать
curl -X POST -H "Content-Type: application/json" \
  -d '{"title":"Buy milk","description":"2 liters"}' \
  http://localhost:8000/todos

Получить
curl http://localhost:8000/todos/1

Обновить
curl -X PUT -H "Content-Type: application/json" \
  -d '{"id":1,"title":"Buy milk","description":"3 liters","completed":true}' \
  http://localhost:8000/todos/1

Удалить
curl -X DELETE http://localhost:8000/todos/1

