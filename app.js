/**
 * Was getting a DNS error with connecting to Mongodb
 * Found working solution from stackOverlow
 * Link: https://stackoverflow.com/questions/79875229/mongodb-connection-failed-error-querysrv-econnrefused
 */
const dns = require("node:dns/promises");
dns.setServers(["1.1.1.1", "1.0.0.1"]);

require('./utils.js');
require('dotenv').config()
const express = require('express');
const session = require('express-session');
const MongoStore = require("connect-mongo").default ?? require("connect-mongo");
const bcrypt = require('bcrypt');
const Joi = require("joi");
const saltRounds = 12;

const app = express();

app.set('view engine', 'ejs');
const PORT = process.env.PORT || 3000;
const expireTime = 1 * 60 * 60 * 1000; //expires after 1 hour  (hours * minutes * seconds * millis)

/* Secret section start */
const mongodb_host = process.env.MONGODB_HOST;
const mongodb_user = process.env.MONGODB_USER;
const mongodb_password = process.env.MONGODB_PASSWORD;
const mongodb_database = process.env.MONGODB_DATABASE;
const mongodb_session_secret = process.env.MONGODB_SESSION_SECRET;

const node_session_secret = process.env.NODE_SESSION_SECRET;
/* Secret section end */

const { database } = include('databaseConnection');
const userCollection = database.db(mongodb_database).collection('users');

var mongoStore = MongoStore.create({
    mongoUrl: `mongodb+srv://${mongodb_user}:${mongodb_password}@${mongodb_host}/${mongodb_database}`,
    crypto: {
        secret: mongodb_session_secret
    }
});


const navLinks = [
	{ name: "Home", url: "/" },
    { name: "Login", url: "/login" },
	{ name: "Members", url: "/members" },
	{ name: "Admin", url: "/admin" },
	{ name: "404", url: "/dne" }
];

app.use((req,res,next) => {
	const pathFolders = req.path.split("/").slice(1);
	const folder = "/" + pathFolders[0];
	app.locals.folder = folder;
	app.locals.navLinks = navLinks;
	next();
});


app.use(express.urlencoded({ extended: false }));

app.use(session({
    secret: node_session_secret,
    store: mongoStore,
    saveUninitialized: false,
    resave: true,
    maxAge: expireTime
}
));


function sessionValidation(req,res,next) {
    if (req.session.authenticated) {
        next();
    }
    else {
        res.redirect('/login');
    }
}

async function adminAuthorization(req, res, next) {
    const result = await userCollection.find({ name: req.session.name }).project({ user_type: 1 }).toArray();
    req.session.user_type = result[0].user_type;
    if (!(req.session.user_type == 'admin')) {
        res.status(403);
        res.render("errorMessage", {error: "Not Authorized"});
        return;
    }
    else {
        next();
    }
}

app.get('/', (req, res) => {
    let authentication = req.session.authenticated;
    let name = req.session.name;
    res.render('index', { authentication: authentication, name: name });
});

app.get('/signup', (req, res) => {
    res.render('signup');
});

app.post('/signupSubmit', async (req, res) => {

    let name = req.body.name;
    let email = req.body.email;
    let password = req.body.password;
    let validate = true;

    const schema = Joi.object(
        {
            name: Joi.string().alphanum().max(20).required(),
            email: Joi.string().max(30).required(),
            password: Joi.string().max(20).required()
        }
    );

    const validationResult = schema.validate({ name, email, password });

    if (validationResult.error != null) {
        console.log(validationResult.error);
        validate = false;
    }
    else {
        let hashedPassword = await bcrypt.hash(password, saltRounds);
        await userCollection.insertOne({ name: name, email: email, password: hashedPassword, user_type: 'user' });
        req.session.name = name;
        req.session.email = email;
        req.session.maxAge = expireTime;
        req.session.password = hashedPassword;
        req.session.authenticated = true;

        return res.redirect('/members');
    }
    res.render('signupSubmit', {
        name: name, email: email, password: password, validate: validate
    });
});

app.get('/login', (req, res) => {
    res.render('login');
});

app.post('/loginSubmit', async (req, res) => {
    let email = req.body.email;
    let password = req.body.password;
    const schema = Joi.string().max(30).required();
    const validationResult = schema.validate(email);

    if (validationResult.error != null) {
        res.render('loginSubmit');
        return;
    }

    const result = await userCollection.find({ email: email }).project({ name: 1, password: 1, user_type: 1 }).toArray();

    if (result.length != 1) {
        res.render('loginSubmit');
        return;
    }

    if (await bcrypt.compare(password, result[0].password)) {
        req.session.authenticated = true;
        req.session.name = result[0].name;
        req.session.user_type = result[0].user_type;
        req.session.cookie.maxAge = expireTime;

        res.redirect('/members');
        return;
    }
    else {
        res.render('loginSubmit');
        return;
    }
});

app.get('/members', (req, res) => {
    if (!req.session.authenticated) {
        res.redirect('/');
    } else {
        let name = req.session.name
        res.render('members', {name: name});
    }
});

app.get('/logout',(req, res) => {
    req.session.destroy();
    res.redirect('/');
});

app.get('/admin', sessionValidation, adminAuthorization, async (req,res) => {
    const result = await userCollection.find().project({name: 1, _id: 1, user_type: 1}).toArray();
    res.render("admin", {users: result, db: userCollection});
});

app.get('/promoteUser', sessionValidation, adminAuthorization, async (req,res)=> {
    await userCollection.updateOne({name: req.query.user}, {$set: {user_type: 'admin' }});
    res.redirect('/admin');
})

app.get('/demoteUser', sessionValidation, adminAuthorization, async (req,res)=> {
    await userCollection.updateOne({name: req.query.user}, {$set: {user_type: 'user' }});
    res.redirect('/admin');
})

app.use(express.static(__dirname + "/public"));

app.use((req, res) => {
    res.status(404);
    res.render("404");
});

app.listen(PORT, () => {
    console.log(`Server is running on port ${PORT}`);
});