#include <exception>
#include <iostream>
int run_punch_tests();
int run_crypto_tests();
int run_signaling_tests();
int run_ice_tests();
int run_manual_code_tests();
int run_manual_input_tests();
int run_ice_diagnostics_tests();
int main() {
    try {
        int failures = 0;
        failures += run_punch_tests();
        failures += run_crypto_tests();
        failures += run_signaling_tests();
        failures += run_ice_tests();
        failures += run_manual_code_tests();
        failures += run_manual_input_tests();
        failures += run_ice_diagnostics_tests();
        std::cout << "{\"suite\":\"all\",\"status\":\"" << (failures ? "FAIL" : "PASS")
                  << "\",\"failures\":" << failures << "}" << std::endl;
        return failures ? 1 : 0;
    } catch (const std::exception &e) {
        std::cerr << "Test exception: " << e.what() << std::endl;
        return 1;
    }
}
