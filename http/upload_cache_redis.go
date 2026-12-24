package fbhttp

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// redisUploadCache is an upload cache for multi replica deployments
type redisUploadCache struct {
	client *redis.Client
}

func newRedisUploadCache(redisURL string) (*redisUploadCache, error) {
	if redisURL == "" {
		return nil, fmt.Errorf("redis URL is required")
	}

	opts, err := redis.ParseURL(redisURL)
	if err != nil {
		return nil, fmt.Errorf("invalid redis URL: %w", err)
	}

	client := redis.NewClient(opts)

	// Test connection
	if err := client.Ping(context.Background()).Err(); err != nil {
		return nil, fmt.Errorf("failed to connect to redis: %w", err)
	}

	return &redisUploadCache{client: client}, nil
}

func (c *redisUploadCache) filePathKey(filePath string) string {
	return "filebrowser:upload:" + filePath
}

// Register stores the upload length and the state of the file. The scoped removal
// callback is unused by the redis backend, which does not delete partial files on
// eviction.
func (c *redisUploadCache) Register(filePath string, fileSize int64, state uploadState, _ func() error) {
	value := fmt.Sprintf("%d %d %d", fileSize, state.size, state.modTime.UnixNano())
	err := c.client.Set(context.Background(), c.filePathKey(filePath), value, uploadCacheTTL).Err()
	if err != nil {
		log.Printf("failed to register upload in redis cache: %v", err)
	}
}

func (c *redisUploadCache) Complete(filePath string) {
	err := c.client.Del(context.Background(), c.filePathKey(filePath)).Err()
	if err != nil {
		log.Printf("failed to complete upload in redis cache: %v", err)
	}
}

func (c *redisUploadCache) GetLength(filePath string) (int64, error) {
	size, _, _, err := c.get(filePath)
	return size, err
}

func (c *redisUploadCache) GetState(filePath string) (uploadState, bool) {
	_, state, ok, err := c.get(filePath)
	return state, ok && err == nil
}

func (c *redisUploadCache) get(filePath string) (size int64, state uploadState, hasState bool, err error) {
	result, err := c.client.Get(context.Background(), c.filePathKey(filePath)).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return 0, state, false, fmt.Errorf("no active upload found for the given path")
		}
		return 0, state, false, fmt.Errorf("redis error: %w", err)
	}

	size, state, hasState, err = parseRedisUpload(result)
	if err != nil {
		return 0, state, false, err
	}

	c.Touch(filePath)

	return size, state, hasState, nil
}

func (c *redisUploadCache) Touch(filePath string) {
	err := c.client.Expire(context.Background(), c.filePathKey(filePath), uploadCacheTTL).Err()
	if err != nil {
		log.Printf("failed to touch upload in redis cache: %v", err)
	}
}

func (c *redisUploadCache) Close() {
	c.client.Close()
}

// parseRedisUpload reads what Register has stored. Another instance that has not
// been updated yet only stores the length.
func parseRedisUpload(value string) (size int64, state uploadState, hasState bool, err error) {
	fields := strings.Fields(value)
	numbers := make([]int64, len(fields))
	for i, field := range fields {
		if numbers[i], err = strconv.ParseInt(field, 10, 64); err != nil {
			return 0, state, false, fmt.Errorf("invalid upload in cache: %w", err)
		}
	}
	switch len(numbers) {
	case 1:
		return numbers[0], state, false, nil
	case 3:
		return numbers[0], uploadState{size: numbers[1], modTime: time.Unix(0, numbers[2])}, true, nil
	default:
		return 0, state, false, fmt.Errorf("invalid upload in cache: %q", value)
	}
}
