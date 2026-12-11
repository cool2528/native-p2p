#include <exception>
#include <iostream>
#include <string>
int run_punch_tests();
int run_crypto_tests();
int run_signaling_tests();
int run_ice_tests();
int run_manual_code_tests();
int run_manual_input_tests();
int run_ice_diagnostics_tests();
int run_sdk_config_tests();
int run_identity_tests();
int run_netmap_tests();
int run_session_tests();
int run_transfer_tests();
int main(int argc, char **argv) {
    // Optional single-suite filter for local debugging: p2p_tests [transfer|session]
    // (CI runs the full binary with no arguments.)
    const std::string only = argc > 1 ? argv[1] : "";
    try {
        if (only == "transfer") {
            const int failures = run_transfer_tests();
            std::cout << "{\"suite\":\"all\",\"status\":\"" << (failures ? "FAIL" : "PASS")
                      << "\",\"failures\":" << failures << "}" << std::endl;
            return failures ? 1 : 0;
        }
        if (only == "session") {
            const int failures = run_session_tests();
            std::cout << "{\"suite\":\"all\",\"status\":\"" << (failures ? "FAIL" : "PASS")
                      << "\",\"failures\":" << failures << "}" << std::endl;
            return failures ? 1 : 0;
        }
        int failures = 0;
        failures += run_punch_tests();
        failures += run_crypto_tests();
        failures += run_signaling_tests();
        failures += run_ice_tests();
        failures += run_manual_code_tests();
        failures += run_manual_input_tests();
        failures += run_ice_diagnostics_tests();
        failures += run_sdk_config_tests();
        failures += run_identity_tests();
        failures += run_netmap_tests();
        failures += run_session_tests();
        failures += run_transfer_tests();
        std::cout << "{\"suite\":\"all\",\"status\":\"" << (failures ? "FAIL" : "PASS")
                  << "\",\"failures\":" << failures << "}" << std::endl;
        return failures ? 1 : 0;
    } catch (const std::exception &e) {
        std::cerr << "Test exception: " << e.what() << std::endl;
        return 1;
    }
}
