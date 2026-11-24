#include <iostream>

#include "dnsdist-lua.hh"
#include "dnsdist-plugins.hh"
#include "redis.hh"
#include "redis-kvs.hh"

static std::optional<dnsdist::plugins::Error> configurationDone()
{
  std::cerr << __PRETTY_FUNCTION__ << std::endl;
  return std::nullopt;
}

static void regularMaintenance()
{
  std::cerr << __PRETTY_FUNCTION__ << std::endl;
}

static void unloading()
{
  std::cerr << __PRETTY_FUNCTION__ << std::endl;
}

static void addLuaBindings([[maybe_unused]] LuaContext& luaCtx, [[maybe_unused]] bool client)
{
#ifdef HAVE_REDIS
  luaCtx.writeFunction("newRedisClient", [client](const std::string& url) {
    if (client) {
      return std::shared_ptr<RedisClient>(nullptr);
    }

    return std::make_shared<RedisClient>(url);
  });

  luaCtx.registerFunction<std::string (std::shared_ptr<RedisClient>::*)(const std::string&)>("get", [](std::shared_ptr<RedisClient>& rc, const std::string& key) {
    std::string result;
    if (!rc) {
      return result;
    }

    auto reply = RedisGetCommand{}(*rc, key);

    if (reply->ok()) {
      result = reply->getValue();
    }

    return result;
  });

  luaCtx.registerFunction<bool (std::shared_ptr<RedisClient>::*)(const std::string&)>("exists", [](std::shared_ptr<RedisClient>& rc, const std::string& key) {
    if (!rc) {
      return false;
    }

    auto reply = RedisExistsCommand{}(*rc, key);

    if (reply->ok()) {
      return reply->getValue();
    }

    return false;
  });

  luaCtx.registerFunction<std::string (std::shared_ptr<RedisClient>::*)(const std::string&, const std::string&)>("hget", [](std::shared_ptr<RedisClient>& rc, const std::string& hash_key, const std::string& key) {
    std::string result;
    if (!rc) {
      return result;
    }

    auto reply = RedisHGetCommand{}(*rc, hash_key, key);

    if (reply->ok()) {
      result = reply->getValue();
    }

    return result;
  });

  luaCtx.registerFunction<bool (std::shared_ptr<RedisClient>::*)(const std::string&, const std::string&)>("hexists", [](std::shared_ptr<RedisClient>& rc, const std::string& hash_key, const std::string& key) {
    if (!rc) {
      return false;
    }

    auto reply = RedisHExistsCommand{}(*rc, hash_key, key);

    if (reply->ok()) {
      return reply->getValue();
    }

    return false;
  });
#endif /* HAVE_REDIS */

#ifdef HAVE_REDIS
  luaCtx.writeFunction("newRedisKVStore", [client](const std::shared_ptr<RedisClient>& redisClient, std::optional<LuaAssociativeTable<boost::variant<std::string, bool, LuaArray<std::string>>>> vars) {
    if (client) {
      return std::shared_ptr<KeyValueStore>(nullptr);
    }

    std::optional<std::string> lookupAction;
    std::optional<std::string> dataName;
    getOptionalValue<std::string>(vars, "dataName", dataName);
    getOptionalValue<std::string>(vars, "lookupAction", lookupAction);

    checkAllParametersConsumed("newRedisKVStore", vars);

    std::string uniqueId = "url=" + redisClient->getUrl().to_string() + ",action=" + lookupAction.value_or("GET") + ",data-name=" + dataName.value_or("") + ",";
    std::string labels = "redis-server=" + redisClient->getUrl().host + ":" + std::to_string(redisClient->getUrl().port) + ",redis-action=" + lookupAction.value_or("GET") + ",data-name=" + dataName.value_or("");
    std::shared_ptr<RedisStats> stats = std::make_shared<RedisStats>(labels);

    dnsdist::configuration::updateRuntimeConfiguration([uniqueId, &stats](dnsdist::configuration::RuntimeConfiguration& config) {
        // TODO: Handle stats in a plugin
      /* if (config.d_redisStats.count(uniqueId) > 0) { */
      /*   throw std::runtime_error("Duplicate redis instance. Combination of arguments has to be unique!"); */
      /* } */
      /* config.d_redisStats.emplace(uniqueId, std::shared_ptr(stats)); */
    });

    return std::shared_ptr<KeyValueStore>(new RedisKVStore(redisClient, lookupAction, dataName, stats));
  });
#endif /* HAVE_REDIS */
}

struct RedisPlugin
{
  RedisPlugin() noexcept
  {
    const dnsdist::plugins::PluginDescription redisPluginDescription{
      .d_configurationDone = configurationDone,
      .d_maintenance = regularMaintenance,
      .d_destroy = unloading,
    };
    auto error = dnsdist::plugins::registerNewPlugin("redis", redisPluginDescription);
    if (error.has_value()) {
      std::cerr << "Error registering the redis plugin: " << error.value() << std::endl;
    }
  }
};

static const RedisPlugin s_plugin;
