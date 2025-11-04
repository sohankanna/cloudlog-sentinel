package com.portfolio.cloudsentinel;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.web.client.RestTemplate; // <-- 1. ADD THIS IMPORT
import org.springframework.context.annotation.Bean; // <-- 2. ADD THIS IMPORT

@EnableScheduling
@SpringBootApplication
public class CloudsentinelApplication {

	public static void main(String[] args) {
		SpringApplication.run(CloudsentinelApplication.class, args);
	}

	/**
	 * 3. ADD THIS ENTIRE METHOD
	 * This creates the RestTemplate tool that IpGeolocationService needs.
	 */
	@Bean
	public RestTemplate restTemplate() {
		return new RestTemplate();
	}
}