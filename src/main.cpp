#include <chrono>
#include <functional>
#include <iostream>
#include <memory>
#include <thread>
#include <vector>
#include "../include/raft_node.hpp"

int main() {
    const int clusterSize = 6;

    auto nodes_ptr = std::make_shared<std::vector<std::shared_ptr<RaftNode>>>();
    nodes_ptr->reserve(clusterSize);
    lof log_file("log_file.log");
    for (int i = 0; i < clusterSize; i++) {
        nodes_ptr->push_back(std::make_shared<RaftNode>(i,log_file));
    }
    for (auto& node : *nodes_ptr) {
        node->setNodes(nodes_ptr);
        node->startSniffer();
    }

    std::vector<std::thread> threads;
    auto start_time = std::chrono::steady_clock::now() + std::chrono::milliseconds(100);
    for (auto& node : *nodes_ptr) {
        threads.emplace_back([node, start_time]() {
            std::this_thread::sleep_until(start_time);
            node->init_from_storage();
            node->Loop();
        });
    }

    for (auto& t : threads) {
        if (t.joinable()) {
            t.join();
        }
    }

    std::cout << "All threads have finished. Main is exiting." << std::endl;
    return 0;
}
