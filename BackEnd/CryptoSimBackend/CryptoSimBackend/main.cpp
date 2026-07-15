#include "crow.h"
#include <pqxx/pqxx>
#include <iostream>

int main()
{
    // Test database connection first
    try {
        
        // pqxx::connection conn("host=localhost port=5432 dbname=cryptosim user=postgres password=Koukifaitmeow!");
        const char* db_password = std::getenv("CRYPTOSIM_DB_PASSWORD");
        if (!db_password) {
            std::cerr << "ERROR: CRYPTOSIM_DB_PASSWORD environment variable not set." << std::endl;
            return 1;
        }

        std::string conn_string = "host=localhost port=5432 dbname=cryptosim user=postgres password=" + std::string(db_password);
        pqxx::connection conn(conn_string);

        std::cout << "Connected to database: " << conn.dbname() << std::endl;

        pqxx::work txn(conn);
        pqxx::result r = txn.exec("SELECT symbol, name FROM cryptocurrencies");
        for (auto row : r) {
            std::cout << row["symbol"].c_str() << " - " << row["name"].c_str() << std::endl;
        }
        txn.commit();
    }
    catch (const std::exception& e) {
        std::cerr << "Database error: " << e.what() << std::endl;
    }

    // Then start the web server
    crow::SimpleApp app;

    CROW_ROUTE(app, "/api/health")([]() {
        return "CryptoSim Pro backend is alive!";
        });

    app.port(8080).multithreaded().run();

    return 0;
}