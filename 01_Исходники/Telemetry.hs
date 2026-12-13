module Telemetry where

import Data.List (find, intercalate, nub)
import Data.Maybe (listToMaybe, mapMaybe)
import Text.Printf (printf)

import Model
import Monitoring
import Flight (flightFor, flightMetrics, initialMetric, recoveryMetric, containmentMetric)
import Tree

-- Один элемент ряда соответствует одной секунде. Пустой ряд является ошибкой.
type Readings = [(Metric, [Double])]

data Observations = Observations
    { beforeResponse :: Readings
    , afterRecovery :: Readings
    , afterContainment :: Readings
    , flightObservation :: Readings
    , inputStates :: [(Gate, Int)]
    } deriving (Eq, Show)

data Profile = Profile
    { profileNo :: Int
    , component :: String
    , monitored :: [Metric]
    } deriving (Eq, Show)

profiles :: [Profile]
profiles = zipWith makeProfile [1..]
    [ ("USB-порт и НСУ", [Integrity, Warnings, PacketLoss, PortSupply, ModeMismatch, Exposure, TrackError])
    , ("Радиоканал управления", [PacketLoss, Delay, ModeMismatch])
    , ("Интерфейс пульта", [Integrity, TrackError, RollError])
    , ("Видеовыход НСУ", [Exposure, PayloadFault])
    , ("Электропитание НСУ и резерв", [Supply, Charge, Cell, Current, Power, Endurance, CpuTemp])
    , ("Приём команд НСУ", [Integrity, Delay, ModeMismatch])
    , ("Подсистема карт и высоты", [Integrity, TrackError, AltitudeError])
    , ("ОС наземной станции", [Integrity, CpuTemp, Load, Warnings])
    , ("ПО наземного управления", [Integrity, TrackError, CourseError, ModeMismatch])
    , ("Приём команд БПЛА", [Integrity, Delay, CourseError])
    , ("Защита канала телеметрии", [Exposure, Integrity])
    , ("Обеспечение достоверности телеметрии", [SensorDelta, AltitudeError, GroundSpeedError, Integrity])
    , ("Защита видеопотока", [Exposure, CameraZoomError, PayloadFault])
    , ("Доступность видеопотока", [PacketLoss, Delay, CameraAngleError, CameraZoomError, PayloadFault])
    , ("Спутниковая навигация", [TrackError, SatelliteCount, GnssQuality, GnssInvalid, CourseError])
    , ("Бортовая прошивка", [Integrity, CpuTemp, Load, MotorTemp, EscTemp, ModeMismatch])
    , ("Доступность аппарата и защита данных", [PacketLoss, Delay, Exposure, Warnings])
    , ("Бортовая сверка GNSS и IMU", [TrackError, AltitudeError, GnssInvalid, SensorDelta, YawError])
    , ("Бортовые датчики", [SensorDelta, PitchError, RollError, YawError, MotorTemp, EscTemp])
    , ("Контроль радиоизлучения", [Exposure, TrackError, ModeMismatch])
    , ("Защита полётных данных", [Exposure, Charge, Integrity])
    , ("Подсистема Remote ID", [IdentityConflict, TrackError, GroundSpeedError, Integrity])
    , ("Идентификация участников роя", [IdentityConflict, NeighborMismatch, Warnings])
    , ("Пересылка в FANET", [PacketLoss, PriorityLoss, Delay])
    , ("Доставка приоритетных сообщений", [PriorityLoss, PacketLoss, Delay])
    , ("Контроль топологии FANET", [NeighborMismatch, Delay, SensorDelta])
    , ("Очередь команд и бортовые ресурсы", [Load, Delay, PriorityLoss, CpuTemp, Power, AirSpeedError])
    ]
  where
    makeProfile n (name, metrics) =
        Profile n name (nub (metrics ++ extra ++ maybe [] flightMetrics (flightFor n)))
      where
        extra = concat [[VideoMissing, CameraHeartbeatMissing, CameraCurrent, CameraTrip] | PayloadFault `elem` metrics]
            ++ concat [[LatitudeError, LongitudeError, AltitudeError, TrackError, PitchError, RollError, YawError]
                      | n `elem` [12,15,18,19]]
            ++ concat [[Charge, ChargeDrop] | n == 27]

rulesFor :: Profile -> [Rule]
rulesFor = map ruleFor . monitored

-- Сравнение строгое. Округление отклонения до 10⁻⁶ единицы убирает
-- подмену равенства двоичной погрешностью при вводе десятичных границ.
deviation :: Rule -> Double -> Double
deviation rule value = fromInteger (round (raw * 1000000)) / 1000000
  where
    raw = case comparison rule of
        Above -> value - reference rule
        Below -> reference rule - value
        Absolute -> abs (value - reference rule)

sustained :: Int -> (a -> Bool) -> [a] -> Bool
sustained n predicate = go 0
  where
    go _ [] = False
    go count (sample : rest)
        | predicate sample = count + 1 >= n || go (count + 1) rest
        | otherwise = go 0 rest

ruleLevel :: Rule -> [Double] -> Level
ruleLevel rule readings
    | sustained (seconds rule) (> criticalTolerance rule) differences = Critical
    | sustained (seconds rule) (> tolerance rule) differences = Warning
    | otherwise = Normal
  where
    differences = map (deviation rule) readings

-- Доля потерь равна числу потерянных / числу ожидавшихся пакетов.
lossPercent :: Int -> Int -> Either String Double
lossPercent expected received
    | expected <= 0 || received < 0 || received > expected = Left "Некорректные счётчики пакетов."
    | otherwise = Right (100 * fromIntegral (expected - received) / fromIntegral expected)

validateRule :: Rule -> Either String ()
validateRule rule
    | Just issue <- valueIssue rule (reference rule) =
        Left ("Некорректное опорное значение. " ++ issue)
    | any outsideNumericRange [tolerance rule, criticalTolerance rule] =
        Left "Допуски должны быть конечными числами с модулем не больше 100000."
    | tolerance rule < 0 = Left "Рабочий допуск должен быть неотрицательным."
    | criticalTolerance rule <= tolerance rule =
        Left "Критический допуск должен быть больше рабочего."
    | seconds rule < 1 || seconds rule > 60 =
        Left "Длительность устойчивого отклонения должна быть от 1 до 60 с."
    | otherwise = Right ()

validateSamples :: Rule -> [Double] -> Either String ()
validateSamples rule values
    | Just issue <- listToMaybe (mapMaybe (valueIssue rule) values) =
        Left ("Некорректное показание. " ++ issue)
    | length values < seconds rule =
        Left (printf "Ряд слишком короткий. Для показателя «%s» нужно не меньше %d отсчётов."
            (measure rule) (seconds rule))
    | otherwise = Right ()

outsideNumericRange :: Double -> Bool
outsideNumericRange value = isNaN value || isInfinite value || abs value > 100000

valueIssue :: Rule -> Double -> Maybe String
valueIssue rule value
    | outsideNumericRange value =
        Just "Введите конечное число с модулем не больше 100000."
    | unit rule == "%" && (value < 0 || value > 100) =
        Just "Процент должен быть от 0 до 100."
    | unit rule == "флаг" && value /= 0 && value /= 1 =
        Just "Допустимые значения флага: 0 и 1."
    | unit rule == "°C" && (value < (-80) || value > 300) =
        Just "Температура должна быть от −80 до 300 °C."
    | unit rule == "ед." && (value < 0 || value /= fromInteger (round value)) =
        Just "Введите целое число от 0 до 100000."
    | unit rule /= "°C" && value < 0 =
        Just "Значение должно быть неотрицательным."
    | otherwise = Nothing

evaluate :: [Rule] -> Readings -> Either String [(Rule, Level)]
evaluate rules input = traverse result rules
  where
    result rule = do
        validateRule rule
        values <- samples rule
        validateSamples rule values
        pure (rule, ruleLevel rule values)

    samples rule = case metric rule of
        PayloadFault -> do
            levels <- traverse cameraLevel
                [VideoMissing, CameraHeartbeatMissing, CameraCurrent, CameraTrip]
            pure [if elem Critical levels then 1 else 0]
        ChargeDrop -> do
            charge <- checkedRawSamples (configured Charge)
            pure (zipWith (\old new -> max 0 (old - new)) charge (drop 1 charge))
        _ -> rawSamples rule
    rawSamples rule = maybe (Left ("Нет измерений. " ++ measure rule)) Right
        (lookup (metric rule) input)
    checkedRawSamples rule = do
        validateRule rule
        values <- rawSamples rule
        validateSamples rule values
        pure values
    cameraLevel key = do
        let rule = configured key
        ruleLevel rule <$> checkedRawSamples rule
    configured key = maybe (ruleFor key) id (find ((== key) . metric) rules)

levelLabel :: Level -> String
levelLabel Normal = "в допуске"
levelLabel Warning = "отклонение"
levelLabel Critical = "критическое отклонение"

ruleText :: Rule -> String
ruleText rule = printf "%s (%s). %s %g, допуск %g, критический допуск %g. Устойчивость %d с."
    (measure rule) (unit rule) direction (reference rule) (tolerance rule) (criticalTolerance rule) (seconds rule)
  where
    direction = case comparison rule of
        Above -> "Превышение относительно"
        Below -> "Снижение относительно"
        Absolute -> "Отклонение от"

data TrialResult = TrialResult
    { observedBefore :: [(Rule, Level)]
    , observedRecovered :: [(Rule, Level)]
    , observedContained :: [(Rule, Level)]
    , observedFlight :: [(Rule, Level)]
    , resultingPath :: Path
    } deriving (Eq, Show)

chooseRoute :: Attack -> Profile -> [Rule] -> Observations -> Either String TrialResult
chooseRoute attack profile rules obs = do
    before <- evaluate rules (beforeResponse obs)
    recovery <- evaluate rules (afterRecovery obs)
    containment <- evaluate rules (afterContainment obs)
    final <- evaluate rules (flightObservation obs)
    selected <- walk (choice before recovery containment final) [] 1 (attackTree attack)
    pure (TrialResult before recovery containment final selected)
  where
    maximumLevel = maximum . (Normal :) . map snd . filter ((/= PortSupply) . metric . fst)
    choice before recovery containment final gate = case gate of
        Certain -> Right 0
        Primary | governed -> Right (flag (hasConfirmation gate && selectedLevel initialMetric before == Normal))
        Secondary | governed -> Right (flag (hasConfirmation gate && selectedLevel initialMetric before == Normal))
        Detected -> Right (flag (detectionLevel before > Normal))
        Residual -> Right (flag (selectedLevel initialMetric before < Critical))
        UsbOvervoltage -> portTransition before (> Normal)
        PayloadType -> portTransition before (== Normal)
        UsbImpact -> Right (usbImpact before)
        Recovered -> Right (flag (hasConfirmation gate && stageLevel recoveryMetric recovery == Normal))
        Contained -> Right (flag (hasConfirmation gate && stageLevel containmentMetric containment < Critical))
        KeyModule -> Right (flag (hasConfirmation gate && levelOf Exposure before == Normal))
        KeyErasure -> Right (flag (hasConfirmation gate && levelOf Exposure recovery == Normal))
        KeyTimeout -> Right (flag (hasConfirmation gate && levelOf Exposure containment < Critical
            && levelOf PacketLoss before == Critical))
        CheckFlight key -> case find ((== key) . metric . fst) final of
            Just (_, level) -> Right (flag (max level (navigationLevel final) < Critical))
            Nothing -> Left ("Нет показания бортового журнала. " ++ show key)
        _ -> maybe (Left ("Не задан наблюдаемый статус " ++ show gate ++ ".")) Right (lookup gate (inputStates obs))
    governed = case flightFor (profileNo profile) of
        Just _ -> True
        Nothing -> False
    detectionLevel values
        | any ((== PortSupply) . metric . fst) values =
            maximumLevel (filter ((`elem` [Integrity, Warnings, PacketLoss]) . metric . fst) values)
        | otherwise = selectedLevel initialMetric values
    selectedLevel select values = case flightFor (profileNo profile) of
        Nothing -> maximumLevel values
        Just spec -> levelOf (select spec) values
    stageLevel selector values = maximum [selectedLevel selector values, navigationLevel values, energyLevel values]
    navigationLevel values = maximum (Normal : [levelOf key values | profileNo profile `elem` [12,15,18,19],
        key <- [LatitudeError, LongitudeError, AltitudeError, TrackError, PitchError, RollError, YawError]])
    energyLevel values = maximum (Normal : [levelOf key values | profileNo profile == 27, key <- [Charge, ChargeDrop]])
    usbImpact values
        | levelOf TrackError values == Critical = 3
        | levelOf ModeMismatch values == Critical = 0
        | levelOf Exposure values == Critical = 1
        | otherwise = 2
    levelOf key = maybe Normal snd . find ((== key) . metric . fst)
    portTransition values predicate = case find ((== PortSupply) . metric . fst) values of
        Just (_, level) -> Right (flag (predicate level))
        Nothing -> Left "Для USB отсутствует контроль напряжения порта."
    hasConfirmation gate = lookup gate (inputStates obs) == Just 0
    flag yes = if yes then 0 else 1
    walk _ steps p (End outcome) = Right (Path (reverse steps) p outcome)
    walk pick steps p (Event name state gate branches) = do
        index <- pick gate
        branch <- case drop index branches of
            first : _ | index >= 0 -> Right first
            _ -> Left ("Номер наблюдаемого перехода вне диапазона. " ++ name)
        let probability = branchProbability branch
            line = PathStep name (branchLabel branch) probability state (branchMitigation branch)
        walk pick (line : steps) (p * probability) (branchNext branch)

-- Контрольные входные ряды для каждого маршрута; ожидаемый лист
-- обходится отдельно, без вызова системы мониторинга.
data Trial = Trial
    { trialNo :: Int
    , expected :: Path
    , input :: Observations
    } deriving (Eq, Show)

allTrials :: Attack -> Profile -> [Trial]
allTrials attack profile = zipWith make [1..] (routes [] [] 1 (attackTree attack))
  where
    routes gates steps p (End outcome) = [(reverse gates, Path (reverse steps) p outcome)]
    routes gates steps p (Event name state gate branches) =
        concat
            [ routes ((gate,i):gates) (line:steps) (p * branchProbability b) (branchNext b)
            | (i,b) <- zip [0..] branches
            , let line = PathStep name (branchLabel b) (branchProbability b) state (branchMitigation b)
            ]
    make n (gates, path) = Trial n path (Observations (series pre) (series recovered) (series contained) (series final) gates)
      where
        is gate i = lookup gate gates == Just i
        pre rule
            | is UsbImpact 0 && metric rule == ModeMismatch = Critical
            | is UsbImpact 1 && metric rule == Exposure = Critical
            | is UsbImpact 3 && metric rule == TrackError = Critical
            | profileNo profile == 17 && metric rule == PacketLoss = Critical
            | metric rule == Exposure && is KeyModule 1 = Critical
            | metric rule == PortSupply =
                if is UsbOvervoltage 0 || is PayloadType 1 then Critical else Normal
            | controls initialMetric rule && is Residual 1 = Critical
            | controls initialMetric rule && (is Residual 0 || is Detected 0) = Warning
            | otherwise = Normal
        recovered rule
            | metric rule == Exposure && is KeyErasure 1 = Critical
            -- У двоичного флага между нормой и отказом нет промежуточного значения.
            | controls recoveryMetric rule && is Recovered 1 =
                if unit rule == "флаг" then Critical else Warning
            | otherwise = Normal
        contained rule
            | metric rule == Exposure && is KeyTimeout 1 = Critical
            | controls containmentMetric rule && is Contained 1 = Critical
            | controls containmentMetric rule = Warning
            | otherwise = Normal
        controls selector rule = case flightFor (profileNo profile) of
            Nothing -> True
            Just spec -> metric rule == selector spec || profileNo profile == 5 && selector spec == Supply
                || selector spec == PayloadFault && metric rule == VideoMissing
        final rule = if is (CheckFlight (metric rule)) 1 then Critical else Normal
        series pick = [(metric rule, replicate (max 5 (seconds rule)) (value rule))
                      | rule <- rulesFor profile, metric rule `notElem` [PayloadFault, ChargeDrop]]
          where
            current = ruleFor Current
            supply = ruleFor Supply
            value rule
                | profileNo profile == 5 && metric rule == Current && pick rule == Warning = 13.1
                | profileNo profile == 5 && metric rule == Power = value current * value supply
                | otherwise = exampleValue rule (pick rule)

exampleValue :: Rule -> Level -> Double
exampleValue rule level = reference rule + direction * difference
  where
    direction = if comparison rule == Below then -1 else 1
    difference = case level of
        Normal -> case comparison rule of
            Above | reference rule == 0 && unit rule /= "ед." && tolerance rule >= 1 -> tolerance rule / 2
            _ -> 0
        Warning -> case unit rule of
            "флаг" -> 0
            "ед." -> fromInteger (floor (tolerance rule) + 1)
            _ -> (tolerance rule + criticalTolerance rule) / 2
        Critical -> case unit rule of
            "флаг" -> 1
            "ед." -> fromInteger (floor (criticalTolerance rule) + 1)
            _ -> criticalTolerance rule + 0.4

resultText :: TrialResult -> String
resultText result =
    "ДО ЗАЩИТНОГО ДЕЙСТВИЯ\n" ++ unlines (map report (observedBefore result))
    ++ "\nПОСЛЕ ПАРИРОВАНИЯ\n" ++ unlines (map report (observedRecovered result))
    ++ "\nПОСЛЕ ОГРАНИЧЕНИЯ ПОСЛЕДСТВИЙ\n" ++ unlines (map report (observedContained result))
    ++ "\nПОСЛЕДНЕЕ БОРТОВОЕ НАБЛЮДЕНИЕ\n" ++ unlines (map report (observedFlight result))
    ++ "\nМАРШРУТ\n" ++ renderPath (resultingPath result)
  where
    report (rule, level) = measure rule ++ " — " ++ levelLabel level

measurementsText :: Readings -> String
measurementsText = intercalate ", " . map one
  where one (item, values) = show item ++ "=" ++ intercalate "/" (map (formatNumber 3) values)
