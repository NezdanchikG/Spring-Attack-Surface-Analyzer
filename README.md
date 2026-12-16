
# Прототип 
### Spring Attack Surface Analyzer

- Java 21
- Apache Maven 3.8+

Сборка
```bash
mvn clean package
```
Вывод JSON-отчёта в консоль:

```bash
java -jar target/spring-attack-surface-analyzer-0.2.0-SNAPSHOT.jar "C:\path\to\SpringSecurityJwtCRUD-SpringSecurityJwtCRUD-0.0.1-SNAPSHOT.jar"```
```
Вывод в консоль и сохранение JSON-отчёта в файл:
```bash
java -jar target/spring-attack-surface-analyzer-0.2.0-SNAPSHOT.jar "C:\path\to\SpringSecurityJwtCRUD-SpringSecurityJwtCRUD-0.0.1-SNAPSHOT.jar" "C:\path\to\reports\SpringSecurityJwtCRUD.json"
```