package dev.narada.jobs;

import com.rabbitmq.client.*;
import java.io.IOException;
import java.util.Map;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;

/** Each instance belongs to one publisher/consumer thread; channels are never shared. */
public final class RabbitTransport implements AutoCloseable {
    public static final String EXCHANGE = "agentlens.jobs.v1";
    public static final String QUEUE = "agentlens.investigations.v1";
    public static final String DEAD = "agentlens.jobs.dead.v1";
    private final ConnectionFactory factory;
    private Connection connection;
    private Channel channel;
    private final AtomicBoolean returned = new AtomicBoolean();

    public RabbitTransport(String host, int port, String username, String password, String virtualHost) {
        factory = new ConnectionFactory();
        factory.setHost(host); factory.setPort(port); factory.setUsername(username);
        factory.setPassword(password); factory.setVirtualHost(virtualHost);
        factory.setConnectionTimeout(5000); factory.setHandshakeTimeout(5000);
        factory.setRequestedHeartbeat(15); factory.setAutomaticRecoveryEnabled(false);
        factory.setNetworkRecoveryInterval(5000);
    }

    public Channel channel() throws IOException, TimeoutException {
        if (channel != null && channel.isOpen()) return channel;
        close();
        connection = factory.newConnection("agentlens-jobs");
        channel = connection.createChannel();
        channel.exchangeDeclare(EXCHANGE, "direct", true);
        channel.exchangeDeclare(DEAD, "direct", true);
        channel.queueDeclare(DEAD, true, false, false, Map.of("x-queue-type", "quorum"));
        channel.queueBind(DEAD, DEAD, "invalid");
        channel.queueDeclare(QUEUE, true, false, false, Map.of(
                "x-queue-type", "quorum", "x-dead-letter-exchange", DEAD,
                "x-dead-letter-routing-key", "invalid", "x-dead-letter-strategy", "at-least-once",
                "x-overflow", "reject-publish", "x-max-length", 10000));
        channel.queueBind(QUEUE, EXCHANGE, "investigate");
        channel.basicQos(1);
        channel.confirmSelect();
        channel.addReturnListener(returnedMessage -> returned.set(true));
        return channel;
    }

    public void publish(byte[] body, String eventId) throws Exception {
        Channel publishing = channel();
        returned.set(false);
        publishing.basicPublish(EXCHANGE, "investigate", true,
                new AMQP.BasicProperties.Builder().contentType("application/json")
                        .deliveryMode(2).messageId(eventId).build(), body);
        publishing.waitForConfirmsOrDie(5000);
        if (returned.get()) throw new IOException("Notification was not routed");
    }

    @Override public void close() {
        if (connection != null) connection.abort();
        channel = null; connection = null;
    }
}
