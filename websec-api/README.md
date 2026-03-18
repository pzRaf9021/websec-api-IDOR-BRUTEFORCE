Dodata klasa LoginAttemptService evidencija neuspesnih pokusaja i privremeni lockout po email-u i po IP
LoginRateLimitFilter filter koji presece bruteforce na post /auth/login na osnovu IP i vraca 429
U AuthenticationFacade dodata email-based bruteforce provera + belezenje uspesnih i neuspesnih pokusaja metoda je prosirena i prima clientIP
UserController (src/main/java/com/example/websecurity/api/UserController.java): više ne loguje ceo login zahtev(da ne “procuri” lozinka), prosleđuje IP u AuthenticationFacade
SecurityConfiguration (src/main/java/com/example/websecurity/security/SecurityConfiguration.java): ubacen LoginRateLimitFilter u filter chain pre autentikacije
AuthenticationRequest (src/main/java/com/example/websecurity/api/dto/AuthenticationRequest.java): dodato maskiranje lozinke u toString() i @JsonProperty(WRITE_ONLY); izbačen Lombok da lozinka nikad ne završi u logovima.
application.properties (src/main/resources/application.properties): dodata podešavanja websec.bruteforce.* (pragovi/prozori/lockout vremena) uz SRB komentare
Na Movie delu nisam morao ništa dodatno da menjam, jer je IDOR zaštita već sprovedena kroz findByIdAndOwnerId i korišćenje userId iz JWT‑a (to si već imao u MovieController/MovieFacade/MovieService/MovieRepository/Movie).


## Build
`mvn clean package`

`java -jar target/web-security.jar`

## MySQL
1. Run 
`docker run -d \
  --name websec-mysql56 \
  -p 3308:3306 \
  -e MYSQL_ROOT_PASSWORD=rootpassword \
  -e MYSQL_DATABASE=websec \
  -v websec_mysql_data:/var/lib/mysql \
  mysql:5.6`
2. `docker exec -it websec-mysql56 mysql -uroot -prootpassword websec`
3. `use websec;`
4. Import data
  
    
    INSERT INTO user ( 
    created, 
    updated, 
    email, 
    first_name, 
    last_name, 
    password 
    ) 
    VALUES ( 
    NOW(6), 
    NOW(6), 
    'maja@maja.com', 
    'Maja', 
    'Maja', 
    '$2a$12$u/WmgPhjwQaI4582VG5p3e75fl/FzbOWlaIPQrZDKD685kdEftuAy' 
    ); 

    INSERT INTO movie ( 
    imdb_score, 
    running_time, 
    year, 
    created, 
    updated, 
    description, 
    director, 
    title 
    ) 
    VALUES 
    (7, 124, 2012, NOW(), NOW(), 'Alien exploration mission', 'Ridley Scott', 'Prometheus'), 
    (8, 117, 1982, NOW(), NOW(), 'A blade runner must pursue and terminate four replicants who stole a ship in space', 'Ridley Scott', 'Blade Runner'), 
    (8, 148, 2010, NOW(), NOW(), 'Dream within a dream', 'Christopher Nolan', 'Inception'); 

## Run
`java -jar target/web-security.jar`

## Or run the service
1. Place the websec-api.service in /etc/systemd/system \
2. Run the service \
`systemctl start websec_api.service`

## Status and Logs

`systemctl start websec_api.service` \
`journalctl -u websec_api -f`
