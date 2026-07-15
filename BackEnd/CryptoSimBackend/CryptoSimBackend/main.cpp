#include "crow.h"
#include <pqxx/pqxx>
#include <sodium.h>
#include <iostream>

int main()
{
    // libsodium must be initialized once before any crypto calls
    if (sodium_init() < 0) {
        std::cerr << "ERROR: libsodium failed to initialize." << std::endl;
        return 1;
    }

    const char* db_password = std::getenv("CRYPTOSIM_DB_PASSWORD");
    if (!db_password) {
        std::cerr << "ERROR: CRYPTOSIM_DB_PASSWORD environment variable not set." << std::endl;
        return 1;
    }

    std::string conn_string = "host=localhost port=5432 dbname=cryptosim user=postgres password=" + std::string(db_password);

    crow::SimpleApp app;

    CROW_ROUTE(app, "/api/health")([]() {
        return "CryptoSim Pro backend is alive!";
        });

    CROW_ROUTE(app, "/api/register").methods("POST"_method)
        ([conn_string](const crow::request& req) {

        // 1. Parse the incoming JSON body
        auto body = crow::json::load(req.body);
        if (!body) {
            return crow::response(400, "Invalid JSON body");
        }

        // 2. Extract fields — check they exist
        if (!body.has("username") || !body.has("email") || !body.has("password")) {
            return crow::response(400, "Missing required fields: username, email, password");
        }

        std::string username = body["username"].s();
        std::string email = body["email"].s();
        std::string password = body["password"].s();

        if (username.empty() || email.empty() || password.empty()) {
            return crow::response(400, "Fields cannot be empty");
        }

        // 3. Hash the password with libsodium's Argon2id
        char hashed_password[crypto_pwhash_STRBYTES];
        if (crypto_pwhash_str(
            hashed_password,
            password.c_str(),
            password.size(),
            crypto_pwhash_OPSLIMIT_INTERACTIVE,
            crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0)
        {
            return crow::response(500, "Password hashing failed (out of memory)");
        }

        // 4. Insert into the database
        try {
            pqxx::connection conn(conn_string);
            pqxx::work txn(conn);

            pqxx::result r = txn.exec(
                "INSERT INTO users (username, email, password_hash) VALUES ($1, $2, $3) RETURNING id",
                pqxx::params{ username, email, std::string(hashed_password) }
            );

            txn.commit();

            int new_id = r[0]["id"].as<int>();

            crow::json::wvalue res;
            res["success"] = true;
            res["user_id"] = new_id;
            res["message"] = "User registered successfully";

            return crow::response(201, res);
        }
        catch (const pqxx::unique_violation& e) {
            return crow::response(409, "Username or email already exists");
        }
        catch (const std::exception& e) {
            std::cerr << "Registration error: " << e.what() << std::endl;
            return crow::response(500, "Internal server error");
        }
            });

    CROW_ROUTE(app, "/api/login").methods("POST"_method)
        ([conn_string](const crow::request& req) {

        auto body = crow::json::load(req.body);
        if (!body) {
            return crow::response(400, "Invalid JSON body");
        }

        if (!body.has("username") || !body.has("password")) {
            return crow::response(400, "Missing required fields: username, password");
        }

        std::string username = body["username"].s();
        std::string password = body["password"].s();

        try {
            pqxx::connection conn(conn_string);
            pqxx::work txn(conn);

            pqxx::result r = txn.exec(
                "SELECT id, password_hash FROM users WHERE username = $1",
                pqxx::params{ username }
            );

            if (r.empty()) {
                return crow::response(401, "Invalid username or password");
            }

            int user_id = r[0]["id"].as<int>();
            std::string stored_hash = r[0]["password_hash"].as<std::string>();

            if (crypto_pwhash_str_verify(stored_hash.c_str(), password.c_str(), password.size()) != 0) {
                return crow::response(401, "Invalid username or password");
            }

            unsigned char raw_token[32];
            randombytes_buf(raw_token, sizeof(raw_token));

            char hex_token[65];
            sodium_bin2hex(hex_token, sizeof(hex_token), raw_token, sizeof(raw_token));

            // Use the SAME txn — no need for a second transaction
            txn.exec(
                "INSERT INTO sessions (token, user_id, expires_at) VALUES ($1, $2, NOW() + INTERVAL '24 hours')",
                pqxx::params{ std::string(hex_token), user_id }
            );

            txn.commit();

            crow::json::wvalue res;
            res["success"] = true;
            res["token"] = std::string(hex_token);
            res["user_id"] = user_id;

            return crow::response(200, res);
        }
        catch (const std::exception& e) {
            std::cerr << "Login error: " << e.what() << std::endl;
            return crow::response(500, "Internal server error");
        }
            });
    app.port(8080).multithreaded().run();

    return 0;
}