// Builds static/app.css from the classes used in the HTML pages: python manage.py build-css
module.exports = {
  darkMode: 'class',
  content: ['./*.html'],
};
