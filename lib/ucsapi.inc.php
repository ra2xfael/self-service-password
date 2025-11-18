<?php
declare(strict_types=1);

namespace SSP\Integration\UCS;

use Exception;

class UCSApiClient {

    private string $apiUrl;
    private string $username;
    private string $password;

    public function __construct(string $apiUrl, string $username, string $password)
    {
        if (!filter_var($apiUrl, FILTER_VALIDATE_URL)) {
            throw new Exception("Invalid API URL");
        }
        $this->apiUrl = rtrim($apiUrl, '/');
        $this->username = $username;
        $this->password = $password;
    }

    private function request(string $method, string $endpoint, ?array $data = null, array $extraHeaders = []): array {
        $url = $this->apiUrl . '/' . ltrim($endpoint, '/');
        $headers = array_merge([
            'User-Agent: SSP-UCS-Integration',
            'Accept: application/json'
        ], $extraHeaders);

        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HEADER => true,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_TIMEOUT => 10,
            CURLOPT_SSL_VERIFYPEER => true
        ]);

        if ($data) {
            $jsonData = json_encode($data, JSON_UNESCAPED_SLASHES);
            $headers[] = 'Content-Type: application/json';
            $headers[] = 'Content-Length: ' . strlen($jsonData);
            curl_setopt($ch, CURLOPT_POSTFIELDS, $jsonData);
        }

        curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);
        curl_setopt($ch, CURLOPT_USERPWD, "{$this->username}:{$this->password}");

        $response = curl_exec($ch);
        if ($response === false) {
            throw new Exception('cURL error: ' . curl_error($ch));
        }

        $info = curl_getinfo($ch);
        curl_close($ch);

        $headerString = substr($response, 0, $info['header_size']);
        $body = substr($response, $info['header_size']);

        return [
            'status' => $info['http_code'],
            'header' => $this->parseHeaders($headerString),
            'body' => json_decode($body, true)
        ];
    }

    private function parseHeaders(string $headerString): array {
        $headers = [];
        foreach (explode("\r\n", $headerString) as $line) {
            if (strpos($line, ':') !== false) {
                [$name, $value] = explode(':', $line, 2);
                $headers[trim($name)] = trim($value);
            }
        }
        return $headers;
    }

    public function changePassword(string $login, string $userDn, string $newPassword): bool {
        $escapedDn = rawurlencode($userDn);
        $response = $this->request('GET', "users/user/{$escapedDn}");

        if ($response['status'] !== 200) {
            throw new Exception("Failed to fetch user object: HTTP {$response['status']}");
        }

        $etag = $response['header']['Etag'] ?? '';
        $position = $response['body']['position'] ?? null;

        if (!$etag || !$position) {
            throw new Exception("Missing ETag or position in UCS response");
        }

        $data = [
            'uuid' => 'string',
            'uri' => "{$this->apiUrl}/users/passwd/{$userDn}",
            'position' => $position,
            'properties' => [
                'username' => $login,
                'password' => $newPassword
            ]
        ];

        $headers = ['If-Match: ' . $etag];
        $updateResponse = $this->request('PUT', "users/user/{$escapedDn}", $data, $headers);

        return $updateResponse['status'] === 204;
    }
}